package ports

import (
	"context"

	"rag-hub/internal/domain/entity"
)

// Retriever executes RBAC pre-filtered Tri-Hybrid search and provenance graph traversal.
type Retriever interface {
	Retrieve(ctx context.Context, req entity.RetrieveRequest, allowedDocIDs []string) (entity.RetrieveResult, error)
	ExploreGraph(ctx context.Context, req entity.GraphExploreRequest, allowedDocIDs []string) (entity.GraphSubgraph, error)
}

// LLMProvider abstracts optional answer generation and IB-Copilot synthesis.
type LLMProvider interface {
	Name() string
	Generate(ctx context.Context, systemPrompt, userPrompt string, opts entity.GenerateOptions) (entity.LLMOutput, error)
}

// CopilotService provides optional read-only security summaries, regex generation, and gap analysis.
type CopilotService interface {
	SummarizeSecurity(ctx context.Context, periodHours int) (entity.LLMOutput, error)
	GenerateRegex(ctx context.Context, description string, sample string) (entity.LLMOutput, error)
	AnalyzeKnowledgeGaps(ctx context.Context, periodHours int) (entity.LLMOutput, error)
}
