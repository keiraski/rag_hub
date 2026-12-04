package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/crypto"
	"rag-hub/pkg/logger"
)

func openTestPool(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("RAGHUB_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("RAGHUB_TEST_DATABASE_URL is not set; skipping live PostgreSQL repository test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := RunMigrations(ctx, pool, logger.New("error", os.Stdout)); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool, ctx
}

func TestStage1And2ReposLivePostgres(t *testing.T) {
	pool, ctx := openTestPool(t)

	userRepo := NewUserRepo(pool)
	agentRepo := NewAgentRepo(pool)
	srcRepo := NewSourceRepo(pool)
	docRepo := NewDocumentRepo(pool)
	aclRepo := NewACLRepo(pool)
	dlpRepo := NewDLPRepo(pool)
	alertRepo := NewAlertRepo(pool)
	auditRepo := NewAuditRepo(pool, alertRepo)

	suffix := uuid.NewString()[:8]
	owner, err := userRepo.Create(ctx, entity.User{
		Email:        fmt.Sprintf("owner-%s@test.local", suffix),
		FullName:     "Owner Test",
		PasswordHash: "hash",
		IsActive:     true,
	}, []string{"knowledge_owner"})
	if err != nil {
		t.Fatalf("UserRepo.Create owner: %v", err)
	}
	reader, err := userRepo.Create(ctx, entity.User{
		Email:        fmt.Sprintf("reader-%s@test.local", suffix),
		FullName:     "Reader Test",
		PasswordHash: "hash",
		IsActive:     true,
	}, []string{"reader"})
	if err != nil {
		t.Fatalf("UserRepo.Create reader: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = pool.Exec(cctx, `DELETE FROM users WHERE id IN ($1::uuid, $2::uuid)`, owner.ID, reader.ID)
	})

	// Session save / active / revoke
	jti := uuid.NewString()
	if err := userRepo.SaveSession(ctx, entity.Session{
		UserID: owner.ID, TokenJTI: jti, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if active, err := userRepo.IsSessionActive(ctx, jti); err != nil || !active {
		t.Fatalf("expected active session, got %v err=%v", active, err)
	}
	if err := userRepo.RevokeSession(ctx, jti); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if active, err := userRepo.IsSessionActive(ctx, jti); err != nil || active {
		t.Fatalf("expected revoked session, got %v err=%v", active, err)
	}

	// SourceRepo + sync_jobs lock
	src, err := srcRepo.Create(ctx, entity.Source{
		Name:            "RepoTest-" + suffix,
		Type:            entity.SourceDemoSeed,
		ConfigEncrypted: []byte{1, 2, 3},
		CreatedBy:       owner.ID,
	})
	if err != nil {
		t.Fatalf("SourceRepo.Create: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = pool.Exec(cctx, `DELETE FROM sources WHERE id = $1::uuid`, src.ID)
	})

	job, err := srcRepo.TryStartSyncJob(ctx, src.ID, "manual")
	if err != nil {
		t.Fatalf("TryStartSyncJob: %v", err)
	}
	if _, err := srcRepo.TryStartSyncJob(ctx, src.ID, "manual"); err == nil {
		t.Fatal("expected duplicate running sync job lock error")
	}
	if err := srcRepo.FinishSyncJob(ctx, job.ID, "ok", 1, 0, ""); err != nil {
		t.Fatalf("FinishSyncJob: %v", err)
	}

	// AgentRepo
	_, prefix, keyHash, _ := crypto.GenerateAPIKey("rh_")
	ag, err := agentRepo.Create(ctx, entity.Agent{
		Name:             "Agent-" + suffix,
		APIKeyPrefix:     prefix,
		APIKeyHash:       keyHash,
		AllowedSourceIDs: []string{src.ID},
		IsActive:         true,
		CreatedBy:        owner.ID,
	})
	if err != nil {
		t.Fatalf("AgentRepo.Create: %v", err)
	}
	t.Cleanup(func() {
		_ = agentRepo.Delete(context.Background(), ag.ID)
	})
	if got, err := agentRepo.GetByKeyHash(ctx, keyHash); err != nil || got.ID != ag.ID {
		t.Fatalf("AgentRepo.GetByKeyHash: %+v err=%v", got, err)
	}

	// DocumentRepo SaveParsedVersionTx v1 & v2 + SoftDelete/Restore
	vec := make([]float32, 384)
	vec[0] = 1
	savedDoc, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{
			SourceID: src.ID, ExternalID: "a.md", Title: "Doc A", MimeType: "text/markdown",
			OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed",
		},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sha-1", RawContent: "Test content"},
		entity.ParsedDocument{
			Chunks: []entity.Chunk{{
				ChunkIndex: 0, ContentText: "Test content", SearchText: "Test content",
				EmbeddingModel: "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
				EmbeddingDim: 384, Embedding: vec,
			}},
		},
	)
	if err != nil {
		t.Fatalf("SaveParsedVersionTx: %v", err)
	}
	if err := docRepo.SoftDelete(ctx, savedDoc.ID, 30); err != nil {
		t.Fatalf("SoftDelete: %v", err)
	}
	if err := docRepo.Restore(ctx, savedDoc.ID); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	// ACLRepo role-name resolution
	rule, err := aclRepo.Create(ctx, entity.ACLRule{
		SubjectType: "role", SubjectID: "reader", ResourceType: "document",
		ResourceID: savedDoc.ID, Actions: []string{"search", "read"}, Effect: "allow", GrantedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("ACLRepo.Create: %v", err)
	}
	t.Cleanup(func() { _ = aclRepo.Delete(context.Background(), rule.ID) })
	subRules, err := aclRepo.ListForSubject(ctx, reader.ID, []string{"reader"})
	if err != nil || len(subRules) == 0 {
		t.Fatalf("ACLRepo.ListForSubject expected >=1 rule, got %d err=%v", len(subRules), err)
	}

	// DLPRepo
	dlpRule, err := dlpRepo.Create(ctx, entity.DLPRule{
		Name: "TestRule-" + suffix, FlagCode: "CUSTOM_TEST", PatternRE2: `\bTOK-\d+\b`,
		Scope: entity.DLPScopeBoth, Action: entity.DLPActionLabel, LabelText: "[TOK]",
		IsGlobalSafetyNet: true, SeverityIfUnflagged: "orange", IsEnabled: true, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("DLPRepo.Create: %v", err)
	}
	t.Cleanup(func() { _ = dlpRepo.Delete(context.Background(), dlpRule.ID) })

	// AuditRepo + AlertRepo deduplication + FlagRequest lifecycle
	reqID := uuid.NewString()
	if err := auditRepo.RecordRequest(ctx, entity.AuditRecord{
		ID: reqID, TraceID: uuid.NewString(), AgentID: ag.ID, UserID: reader.ID, DocumentID: savedDoc.ID,
		RoleSnapshot: []string{"reader"}, Endpoint: "GET /v1/documents/{id}",
		PolicyDecision: "deny", DenyReason: "rbac_explicit_or_default_deny", TotalDurationMS: 4,
	}); err != nil {
		t.Fatalf("RecordRequest: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_requests WHERE id = $1::uuid`, reqID)
	})
	cnt, err := alertRepo.CountRecentDenials(ctx, reader.ID, savedDoc.ID, time.Now().UTC().Add(-5*time.Minute))
	if err != nil || cnt < 1 {
		t.Fatalf("CountRecentDenials expected >=1, got %d err=%v", cnt, err)
	}

	alertID := uuid.NewString()
	al := entity.SecurityAlert{
		ID: alertID, Severity: "red", Category: "unflagged_secret", FlagCode: "SECRETS_JWT",
		DocumentID: savedDoc.ID, RequestID: reqID, Summary: "Unflagged secret in Doc A",
	}
	if err := alertRepo.CreateOrDeduplicateAlert(ctx, al); err != nil {
		t.Fatalf("CreateOrDeduplicateAlert #1: %v", err)
	}
	if err := alertRepo.CreateOrDeduplicateAlert(ctx, al); err != nil {
		t.Fatalf("CreateOrDeduplicateAlert #2: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM security_alerts WHERE id = $1::uuid`, alertID)
	})

	fr, err := alertRepo.CreateFlagRequest(ctx, entity.FlagRequest{
		DocumentID: savedDoc.ID, RequestedFlag: "SECRETS_JWT", Reason: "unflagged JWT",
		AlertID: alertID, RequestedBy: owner.ID, AssignedTo: owner.ID,
	})
	if err != nil {
		t.Fatalf("CreateFlagRequest: %v", err)
	}
	if err := alertRepo.ResolveFlagRequest(ctx, fr.ID, "applied", owner.ID, "added"); err != nil {
		t.Fatalf("ResolveFlagRequest: %v", err)
	}
	updatedDoc, err := docRepo.GetByID(ctx, savedDoc.ID)
	if err != nil || !slices.Contains(updatedDoc.SensitivityFlags, "SECRETS_JWT") {
		t.Fatalf("expected SECRETS_JWT on document after ResolveFlagRequest, got %+v err=%v", updatedDoc.SensitivityFlags, err)
	}
	if rep, err := alertRepo.GetTrafficLightReport(ctx, 24); err != nil || rep.PeriodHours != 24 {
		t.Fatalf("GetTrafficLightReport: %+v err=%v", rep, err)
	}
}

func TestStage3MonitoringAndDocExtensionsLivePostgres(t *testing.T) {
	pool, ctx := openTestPool(t)

	userRepo := NewUserRepo(pool)
	srcRepo := NewSourceRepo(pool)
	docRepo := NewDocumentRepo(pool)
	auditRepo := NewAuditRepo(pool, nil)
	monRepo := NewMonitoringRepo(pool, auditRepo)

	suffix := uuid.NewString()[:8]
	owner, err := userRepo.Create(ctx, entity.User{
		Email: fmt.Sprintf("m3-owner-%s@test.local", suffix), FullName: "M3 Owner",
		PasswordHash: "hash", IsActive: true,
	}, []string{"knowledge_owner"})
	if err != nil {
		t.Fatalf("UserRepo.Create: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1::uuid`, owner.ID)
	})

	// 1. SourceRepo.Update PATCH fix preserves ConfigEncrypted when nil or empty.
	origEnc := []byte("encrypted-secret-v1")
	src, err := srcRepo.Create(ctx, entity.Source{
		Name: "M3Src-" + suffix, Type: entity.SourceDemoSeed,
		ConfigEncrypted: origEnc, SyncSchedule: "0 * * * *", CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("SourceRepo.Create: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM sources WHERE id = $1::uuid`, src.ID)
	})

	if err := srcRepo.Update(ctx, entity.Source{ID: src.ID, Name: "M3Src-Patched-" + suffix, SyncSchedule: "*/15 * * * *"}); err != nil {
		t.Fatalf("SourceRepo.Update nil ConfigEncrypted: %v", err)
	}
	gotSrc, err := srcRepo.GetByID(ctx, src.ID)
	if err != nil || gotSrc.Name != "M3Src-Patched-"+suffix || string(gotSrc.ConfigEncrypted) != string(origEnc) {
		t.Fatalf("expected ConfigEncrypted preserved on nil PATCH, got %+v err=%v", gotSrc, err)
	}

	if err := srcRepo.Update(ctx, entity.Source{ID: src.ID, Name: "M3Src-Empty-" + suffix, ConfigEncrypted: []byte{}}); err != nil {
		t.Fatalf("SourceRepo.Update empty ConfigEncrypted: %v", err)
	}
	gotSrc, err = srcRepo.GetByID(ctx, src.ID)
	if err != nil || string(gotSrc.ConfigEncrypted) != string(origEnc) {
		t.Fatalf("expected ConfigEncrypted preserved on empty PATCH, got %q err=%v", gotSrc.ConfigEncrypted, err)
	}

	newEnc := []byte("encrypted-secret-v2")
	if err := srcRepo.Update(ctx, entity.Source{ID: src.ID, Name: "M3Src-NewEnc-" + suffix, ConfigEncrypted: newEnc}); err != nil {
		t.Fatalf("SourceRepo.Update new ConfigEncrypted: %v", err)
	}
	gotSrc, err = srcRepo.GetByID(ctx, src.ID)
	if err != nil || string(gotSrc.ConfigEncrypted) != string(newEnc) {
		t.Fatalf("expected ConfigEncrypted updated to v2, got %q err=%v", gotSrc.ConfigEncrypted, err)
	}
	if err := srcRepo.Update(ctx, entity.Source{ID: uuid.NewString(), Name: "Missing"}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("expected pgx.ErrNoRows for missing source, got %v", err)
	}

	// 2. DocumentRepo extensions: GetChunksByDocument, GetGraphByDocument, ListEntities.
	page1, page2 := 1, 2
	docAllowed, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{
			SourceID: src.ID, ExternalID: "allowed-" + suffix + ".md", Title: "Allowed Runbook " + suffix,
			MimeType: "text/markdown", OwnerID: owner.ID, CurrentVersion: 1,
			Tags: []string{"tag_billing_" + suffix}, IndexStatus: "indexed",
		},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sha-m3-1", RawContent: "BillingCore depends on AuthGate"},
		entity.ParsedDocument{
			Chunks: []entity.Chunk{
				{ChunkIndex: 0, SectionPath: "Intro", PageNumber: &page1, ContentText: "BillingCore overview", SearchText: "BillingCore overview", CharStart: 0, CharEnd: 20},
				{ChunkIndex: 1, SectionPath: "Auth", PageNumber: &page2, ContentText: "AuthGate integration", SearchText: "AuthGate integration", CharStart: 21, CharEnd: 41},
			},
			Entities: []entity.ExtractedEntity{
				{EntityType: "service", CanonicalName: "BillingCore_" + suffix, ChunkIndex: 0},
				{EntityType: "service", CanonicalName: "AuthGate_" + suffix, ChunkIndex: 1},
			},
			Edges: []entity.ExtractedEdge{
				{FromType: "service", FromName: "BillingCore_" + suffix, ToType: "service", ToName: "AuthGate_" + suffix, RelationType: "depends_on", Weight: 0.9},
			},
		},
	)
	if err != nil {
		t.Fatalf("SaveParsedVersionTx allowed: %v", err)
	}

	docDead, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{
			SourceID: src.ID, ExternalID: "dead-" + suffix + ".md", Title: "Unused Doc " + suffix,
			MimeType: "text/markdown", OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed",
		},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sha-m3-dead", RawContent: "Never queried"},
		entity.ParsedDocument{Chunks: []entity.Chunk{{ChunkIndex: 0, ContentText: "Never queried", SearchText: "Never queried"}}},
	)
	if err != nil {
		t.Fatalf("SaveParsedVersionTx dead: %v", err)
	}

	docDenied, err := docRepo.SaveParsedVersionTx(ctx,
		entity.Document{
			SourceID: src.ID, ExternalID: "denied-" + suffix + ".md", Title: "Secret Merger " + suffix,
			MimeType: "text/markdown", OwnerID: owner.ID, CurrentVersion: 1, IndexStatus: "indexed",
		},
		entity.DocumentVersion{VersionNum: 1, ContentSHA256: "sha-m3-denied", RawContent: "Top secret"},
		entity.ParsedDocument{Chunks: []entity.Chunk{{ChunkIndex: 0, ContentText: "Top secret", SearchText: "Top secret"}}},
	)
	if err != nil {
		t.Fatalf("SaveParsedVersionTx denied: %v", err)
	}

	chunks, err := docRepo.GetChunksByDocument(ctx, docAllowed.ID)
	if err != nil || len(chunks) != 2 || chunks[0].ChunkIndex != 0 || chunks[1].ChunkIndex != 1 {
		t.Fatalf("GetChunksByDocument expected 2 ordered chunks, got %d err=%v", len(chunks), err)
	}
	sub, err := docRepo.GetGraphByDocument(ctx, docAllowed.ID)
	if err != nil || len(sub.Nodes) != 2 || len(sub.Edges) != 1 {
		t.Fatalf("GetGraphByDocument expected 2 nodes 1 edge, got %d/%d err=%v", len(sub.Nodes), len(sub.Edges), err)
	}
	ents, err := docRepo.ListEntities(ctx, []string{docAllowed.ID}, "BillingCore_"+suffix, 10)
	if err != nil || len(ents) != 1 || ents[0].CanonicalName != "BillingCore_"+suffix {
		t.Fatalf("ListEntities expected BillingCore_%s, got %+v err=%v", suffix, ents, err)
	}
	if emptyEnts, err := docRepo.ListEntities(ctx, nil, "Billing", 10); err != nil || len(emptyEnts) != 0 {
		t.Fatalf("ListEntities empty allowedDocIDs expected 0, got %d err=%v", len(emptyEnts), err)
	}

	// Soft-deleted document immediately disappears from chunk/graph/entity queries.
	if err := docRepo.SoftDelete(ctx, docAllowed.ID, 30); err != nil {
		t.Fatalf("SoftDelete: %v", err)
	}
	if delChunks, err := docRepo.GetChunksByDocument(ctx, docAllowed.ID); err != nil || len(delChunks) != 0 {
		t.Fatalf("expected 0 chunks for soft-deleted doc, got %d err=%v", len(delChunks), err)
	}
	if delGraph, err := docRepo.GetGraphByDocument(ctx, docAllowed.ID); err != nil || len(delGraph.Nodes) != 0 || len(delGraph.Edges) != 0 {
		t.Fatalf("expected empty graph for soft-deleted doc, got %+v err=%v", delGraph, err)
	}
	if err := docRepo.Restore(ctx, docAllowed.ID); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	// 3. MonitoringRepo + Zero-Trust was_permitted=TRUE isolation.
	reqAllowedID := uuid.NewString()
	reqGapID := uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM dlp_events WHERE request_id IN ($1::uuid, $2::uuid)`, reqAllowedID, reqGapID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_requests WHERE id IN ($1::uuid, $2::uuid)`, reqAllowedID, reqGapID)
	})

	score := float32(0.91)
	rank := 1
	if err := auditRepo.RecordRequest(ctx, entity.AuditRecord{
		ID: reqAllowedID, TraceID: uuid.NewString(), UserID: owner.ID,
		RoleSnapshot: []string{"knowledge_owner"}, Endpoint: "POST /v1/retrieve",
		QueryTextRedacted: "BillingCore auth " + suffix, PolicyDecision: "partial_deny",
		RetrievalStrategy: "tri_hybrid", RerankApplied: true, ChunksReturned: 1,
		CitationsCount: 1, TopScore: &score, TotalDurationMS: 25,
		SpansMS: map[string]int{"bm25": 8, "vector": 10},
	}); err != nil {
		t.Fatalf("RecordRequest allowed: %v", err)
	}
	if err := auditRepo.RecordUsage(ctx, []entity.DocUsageEvent{
		{
			RequestID: reqAllowedID, DocumentID: docAllowed.ID, DocumentTitleSnapshot: docAllowed.Title,
			SourceID: src.ID, ChunkID: chunks[0].ID, Channel: "bm25", RankPos: &rank, Score: &score, WasPermitted: true,
		},
		{
			RequestID: reqAllowedID, DocumentID: docDenied.ID, DocumentTitleSnapshot: docDenied.Title,
			SourceID: src.ID, WasPermitted: false,
		},
	}); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if err := auditRepo.RecordDLPEvents(ctx, []entity.DLPEvent{{
		RequestID: reqAllowedID, DocumentID: docAllowed.ID, RuleName: "PII_EMAIL",
		FlagCode: "PII_EMAIL", Stage: "retrieval_output", ActionApplied: "mask_tail",
		Location: "chunk_text", MatchesCount: 2, WasDocFlagged: true,
	}}); err != nil {
		t.Fatalf("RecordDLPEvents: %v", err)
	}
	if err := auditRepo.RecordRequest(ctx, entity.AuditRecord{
		ID: reqGapID, TraceID: uuid.NewString(), UserID: owner.ID,
		RoleSnapshot: []string{"knowledge_owner"}, Endpoint: "POST /v1/retrieve",
		QueryTextRedacted: "missing runbook " + suffix, PolicyDecision: "allow",
		RetrievalStrategy: "bm25_graph_fallback", IsNoAnswer: true, TotalDurationMS: 12,
	}); err != nil {
		t.Fatalf("RecordRequest gap: %v", err)
	}

	sum, err := monRepo.GetDashboardSummary(ctx, 24)
	if err != nil || sum.TotalRequests < 2 || sum.FallbackRequests < 1 || sum.DLPTotalMatches < 2 {
		t.Fatalf("GetDashboardSummary unexpected: %+v err=%v", sum, err)
	}
	list, err := monRepo.ListAuditRecords(ctx, 20, 0)
	if err != nil || len(list) == 0 {
		t.Fatalf("ListAuditRecords expected non-empty, got %d err=%v", len(list), err)
	}

	detail, err := monRepo.GetAuditDetail(ctx, reqAllowedID)
	if err != nil {
		t.Fatalf("GetAuditDetail: %v", err)
	}
	if len(detail.UsageEvents) != 1 || detail.UsageEvents[0].DocumentID != docAllowed.ID || !detail.UsageEvents[0].WasPermitted {
		t.Fatalf("GetAuditDetail leaked denied doc or wrong usage events: %+v", detail.UsageEvents)
	}
	if len(detail.DLPEvents) != 1 || detail.DLPEvents[0].MatchesCount != 2 {
		t.Fatalf("GetAuditDetail expected 1 DLP event, got %+v", detail.DLPEvents)
	}

	deniedItems, err := monRepo.GetDeniedDemand(ctx, 24, 50)
	if err != nil {
		t.Fatalf("GetDeniedDemand: %v", err)
	}
	foundDenied := false
	for _, item := range deniedItems {
		if item.DocumentID == docDenied.ID {
			foundDenied = true
		}
	}
	if !foundDenied {
		t.Fatalf("expected docDenied (%s) in GetDeniedDemand, got %+v", docDenied.ID, deniedItems)
	}

	docStats, err := monRepo.GetDocumentStats(ctx, 24, 50)
	if err != nil {
		t.Fatalf("GetDocumentStats: %v", err)
	}
	foundAllowedStat := false
	for _, st := range docStats {
		if st.DocumentID == docDenied.ID {
			t.Fatalf("denied doc leaked into GetDocumentStats: %+v", st)
		}
		if st.DocumentID == docAllowed.ID {
			foundAllowedStat = true
		}
	}
	if !foundAllowedStat {
		t.Fatalf("expected docAllowed in GetDocumentStats, got %+v", docStats)
	}

	topics, err := monRepo.GetTopics(ctx, 24, 50)
	if err != nil {
		t.Fatalf("GetTopics: %v", err)
	}
	foundTag, foundEntity := false, false
	for _, tp := range topics {
		if tp.Kind == "tag" && tp.Topic == "tag_billing_"+suffix {
			foundTag = true
		}
		if tp.Kind == "entity" && tp.Topic == "BillingCore_"+suffix {
			foundEntity = true
		}
	}
	if !foundTag || !foundEntity {
		t.Fatalf("GetTopics expected tag & entity for %s, got %+v", suffix, topics)
	}

	dead, err := monRepo.GetDeadKnowledge(ctx, 30, 100)
	if err != nil {
		t.Fatalf("GetDeadKnowledge: %v", err)
	}
	foundDead := false
	for _, dk := range dead {
		if dk.DocumentID == docAllowed.ID {
			t.Fatalf("used docAllowed should not be in GetDeadKnowledge: %+v", dk)
		}
		if dk.DocumentID == docDead.ID {
			foundDead = true
		}
	}
	if !foundDead {
		t.Fatalf("expected docDead in GetDeadKnowledge, got %+v", dead)
	}

	gaps, err := monRepo.GetKnowledgeGaps(ctx, 24, 50)
	if err != nil {
		t.Fatalf("GetKnowledgeGaps: %v", err)
	}
	foundGap := false
	for _, g := range gaps {
		if g.QueryText == "missing runbook "+suffix {
			foundGap = true
		}
	}
	if !foundGap {
		t.Fatalf("expected missing runbook query in GetKnowledgeGaps, got %+v", gaps)
	}
}
