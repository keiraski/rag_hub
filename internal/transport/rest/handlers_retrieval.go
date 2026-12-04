package rest

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
	"rag-hub/internal/llm"
	"rag-hub/internal/retrieval"
)

// RetrievalRunner defines actor-aware search and graph exploration operations.
type RetrievalRunner interface {
	Search(ctx context.Context, actor entity.ActingUser, endpoint string, req entity.RetrieveRequest) (entity.RetrieveResult, error)
	ExploreGraphForActor(ctx context.Context, actor entity.ActingUser, endpoint string, req entity.GraphExploreRequest) (entity.GraphSubgraph, error)
}

// RetrievalHandlers serves /v1/retrieve, /v1/answer, /v1/graph/explore, and /v1/feedback.
type RetrievalHandlers struct {
	retrieval RetrievalRunner
	llm       ports.LLMProvider
	dlpRepo   ports.DLPRepository
	dlpEngine ports.DLPEngine
	audit     ports.AuditRecorder
}

// NewRetrievalHandlers constructs RetrievalHandlers.
func NewRetrievalHandlers(
	retrieval RetrievalRunner,
	llmProvider ports.LLMProvider,
	dlpRepo ports.DLPRepository,
	dlpEngine ports.DLPEngine,
	audit ports.AuditRecorder,
) *RetrievalHandlers {
	return &RetrievalHandlers{
		retrieval: retrieval,
		llm:       llmProvider,
		dlpRepo:   dlpRepo,
		dlpEngine: dlpEngine,
		audit:     audit,
	}
}

type retrievePayload struct {
	Query     string   `json:"query"`
	SourceIDs []string `json:"source_ids,omitempty"`
	TopK      int      `json:"top_k"`
	UseGraph  *bool    `json:"use_graph"`
}

func (h *RetrievalHandlers) Retrieve(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req retrievePayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "query is required")
		return
	}
	useGraph := true
	if req.UseGraph != nil {
		useGraph = *req.UseGraph
	}
	res, err := h.retrieval.Search(r.Context(), actor, "/v1/retrieve", entity.RetrieveRequest{
		Query:     req.Query,
		SourceIDs: req.SourceIDs,
		TopK:      req.TopK,
		UseGraph:  useGraph,
	})
	if err != nil {
		writeRetrievalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type answerPayload struct {
	Query       string   `json:"query"`
	SourceIDs   []string `json:"source_ids,omitempty"`
	TopK        int      `json:"top_k"`
	UseGraph    *bool    `json:"use_graph"`
	MaxTokens   int      `json:"max_tokens"`
	Temperature *float32 `json:"temperature"`
}

type answerCitation struct {
	DocumentID    string  `json:"document_id"`
	DocumentTitle string  `json:"document_title"`
	SourceID      string  `json:"source_id"`
	SourceURL     string  `json:"source_url,omitempty"`
	VersionNum    int     `json:"version_num"`
	PageNumber    *int    `json:"page_number,omitempty"`
	SectionPath   string  `json:"section_path,omitempty"`
	Score         float32 `json:"score"`
}

type answerResponse struct {
	RequestID         string           `json:"request_id"`
	PolicyDecision    string           `json:"policy_decision"`
	RetrievalStrategy string           `json:"retrieval_strategy"`
	Strategy          string           `json:"strategy"`
	IsNoAnswer        bool             `json:"is_no_answer"`
	Answer            string           `json:"answer"`
	Citations         []answerCitation `json:"citations"`
	Graph             entity.GraphSubgraph `json:"graph"`
	LLMModel          string           `json:"llm_model"`
	TokensIn          int              `json:"tokens_in"`
	TokensOut         int              `json:"tokens_out"`
	FallbackUsed      bool             `json:"fallback_used"`
	SpansMS           map[string]int   `json:"spans_ms"`
}

func (h *RetrievalHandlers) Answer(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req answerPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "query is required")
		return
	}
	useGraph := true
	if req.UseGraph != nil {
		useGraph = *req.UseGraph
	}
	res, err := h.retrieval.Search(r.Context(), actor, "/v1/answer", entity.RetrieveRequest{
		Query:     req.Query,
		SourceIDs: req.SourceIDs,
		TopK:      req.TopK,
		UseGraph:  useGraph,
	})
	if err != nil {
		writeRetrievalError(w, err)
		return
	}

	spans := res.SpansMS
	if spans == nil {
		spans = map[string]int{}
	}
	if res.IsNoAnswer || len(res.Hits) == 0 {
		out := llm.BuildExtractiveAnswer(req.Query, nil)
		modelName := h.activeLLMName()
		h.recordLLMTelemetry(r.Context(), res.RequestID, modelName, 0, 0, 0)
		writeJSON(w, http.StatusOK, answerResponse{
			RequestID:         res.RequestID,
			PolicyDecision:    res.PolicyDecision,
			RetrievalStrategy: res.Strategy,
			Strategy:          res.Strategy,
			IsNoAnswer:        true,
			Answer:            out.Text,
			Citations:         []answerCitation{},
			Graph:             res.Graph,
			LLMModel:          modelName,
			FallbackUsed:      modelName == "extractive",
			SpansMS:           spans,
		})
		return
	}

	llmStart := time.Now()
	opts := normalizeGenerateOpts(req.MaxTokens, req.Temperature)
	out := h.generateAnswer(r.Context(), req.Query, res.Hits, opts)
	llmMS := int(time.Since(llmStart).Milliseconds())
	spans["llm"] = llmMS
	h.recordLLMTelemetry(r.Context(), res.RequestID, out.Model, out.TokensIn, out.TokensOut, llmMS)

	answerText := h.sanitizeOutputText(r.Context(), out.Text)
	writeJSON(w, http.StatusOK, answerResponse{
		RequestID:         res.RequestID,
		PolicyDecision:    res.PolicyDecision,
		RetrievalStrategy: res.Strategy,
		Strategy:          res.Strategy,
		IsNoAnswer:        false,
		Answer:            answerText,
		Citations:         buildCitations(res.Hits, req.TopK),
		Graph:             res.Graph,
		LLMModel:          out.Model,
		TokensIn:          out.TokensIn,
		TokensOut:         out.TokensOut,
		FallbackUsed:      out.FallbackUsed,
		SpansMS:           spans,
	})
}

func (h *RetrievalHandlers) ExploreGraph(w http.ResponseWriter, r *http.Request) {
	actor, _ := ActorFromContext(r.Context())
	var req entity.GraphExploreRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.EntityName) == "" && strings.TrimSpace(req.DocumentID) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "entity_name or document_id is required")
		return
	}
	if req.DocumentID != "" {
		if _, err := uuid.Parse(req.DocumentID); err != nil {
			writeError(w, http.StatusBadRequest, "validation_error", "document_id must be a valid UUID")
			return
		}
	}
	sub, err := h.retrieval.ExploreGraphForActor(r.Context(), actor, "/v1/graph/explore", req)
	if err != nil {
		writeRetrievalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sub)
}

type feedbackPayload struct {
	RequestID string `json:"request_id"`
	Feedback  string `json:"feedback"`
	Comment   string `json:"comment"`
}

func (h *RetrievalHandlers) Feedback(w http.ResponseWriter, r *http.Request) {
	var req feedbackPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if _, err := uuid.Parse(strings.TrimSpace(req.RequestID)); err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "request_id must be a valid UUID")
		return
	}
	if req.Feedback != "helpful" && req.Feedback != "unhelpful" {
		writeError(w, http.StatusBadRequest, "validation_error", "feedback must be 'helpful' or 'unhelpful'")
		return
	}
	comment := h.sanitizeOutputText(r.Context(), strings.TrimSpace(req.Comment))
	if err := h.audit.UpdateFeedback(r.Context(), req.RequestID, req.Feedback, comment); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "request_not_found", "audit request not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "feedback_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"request_id": req.RequestID, "feedback": req.Feedback})
}

func (h *RetrievalHandlers) activeLLMName() string {
	if h.llm == nil || strings.TrimSpace(h.llm.Name()) == "" {
		return "extractive"
	}
	return h.llm.Name()
}

func (h *RetrievalHandlers) recordLLMTelemetry(ctx context.Context, requestID, model string, tokensIn, tokensOut, llmMS int) {
	if h.audit == nil || requestID == "" {
		return
	}
	if updater, ok := h.audit.(interface {
		UpdateLLMTelemetry(context.Context, string, string, int, int, int) error
	}); ok {
		_ = updater.UpdateLLMTelemetry(ctx, requestID, model, tokensIn, tokensOut, llmMS)
	}
}

func (h *RetrievalHandlers) generateAnswer(ctx context.Context, query string, hits []entity.RetrieveHit, opts entity.GenerateOptions) entity.LLMOutput {
	if h.llm == nil || h.llm.Name() == "extractive" {
		return llm.BuildExtractiveAnswer(query, hits)
	}
	sysPrompt, userPrompt := llm.FormatContextPrompt(query, hits)
	out, err := h.llm.Generate(ctx, sysPrompt, userPrompt, opts)
	if err != nil {
		return llm.BuildExtractiveAnswer(query, hits)
	}
	return out
}

func (h *RetrievalHandlers) sanitizeOutputText(ctx context.Context, text string) string {
	if text == "" || h.dlpRepo == nil || h.dlpEngine == nil {
		return text
	}
	rules, err := h.dlpRepo.ListEnabled(ctx)
	if err != nil {
		return text
	}
	outRules := make([]entity.DLPRule, 0, len(rules))
	for _, r := range rules {
		if r.IsEnabled && (r.Scope == entity.DLPScopeOutput || r.Scope == entity.DLPScopeBoth) {
			outRules = append(outRules, r)
		}
	}
	res, err := h.dlpEngine.SanitizeQuery(ctx, text, outRules)
	if err != nil {
		return text
	}
	return res.SanitizedText
}

func normalizeGenerateOpts(maxTokens int, temp *float32) entity.GenerateOptions {
	if maxTokens <= 0 {
		maxTokens = 700
	} else if maxTokens > 4096 {
		maxTokens = 4096
	}
	t := float32(0.2)
	if temp != nil {
		t = *temp
		if t < 0 {
			t = 0
		} else if t > 1.0 {
			t = 1.0
		}
	}
	return entity.GenerateOptions{MaxTokens: maxTokens, Temperature: t}
}

func buildCitations(hits []entity.RetrieveHit, topK int) []answerCitation {
	limit := len(hits)
	if topK > 0 && topK < limit {
		limit = topK
	}
	out := make([]answerCitation, 0, limit)
	var seen []string
	for _, h := range hits {
		if len(out) >= limit {
			break
		}
		page := 0
		if h.PageNumber != nil {
			page = *h.PageNumber
		}
		key := h.DocumentID + ":" + string(rune(h.VersionNum)) + ":" + string(rune(page))
		if slices.Contains(seen, key) {
			continue
		}
		seen = append(seen, key)
		out = append(out, answerCitation{
			DocumentID:    h.DocumentID,
			DocumentTitle: h.DocumentName,
			SourceID:      h.SourceID,
			SourceURL:     h.SourceURL,
			VersionNum:    h.VersionNum,
			PageNumber:    h.PageNumber,
			SectionPath:   h.SectionPath,
			Score:         h.Score,
		})
	}
	return out
}

func writeRetrievalError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, retrieval.ErrAdminContentIsolation):
		writeError(w, http.StatusForbidden, "admin_content_isolation", err.Error())
	case errors.Is(err, retrieval.ErrInvalidQuery):
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "retrieval_failed", err.Error())
	}
}
