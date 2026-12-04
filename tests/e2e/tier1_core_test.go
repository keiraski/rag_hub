//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTier1Core(t *testing.T) {
	env := setupE2EEnv(t)

	runTier1F01RBAC(t, env)
	runTier1F02BM25(t, env)
	runTier1F03Vector(t, env)
	runTier1F04Graph(t, env)
	runTier1F05RRFRerank(t, env)
	runTier1F06Fallback(t, env)
	runTier1F07DLP(t, env)
	runTier1F08Retrieve(t, env)
	runTier1F09Answer(t, env)
	runTier1F10GetDocument(t, env)
	runTier1F11Sources(t, env)
	runTier1F12GraphExplore(t, env)
	runTier1F13Feedback(t, env)
	runTier1F14AdminSources(t, env)
	runTier1F15DocumentsCatalog(t, env)
	runTier1F16MonitoringSSE(t, env)
	runTier1F17OpenAPIDocs(t, env)
	runTier1F18MCPTransport(t, env)
	runTier1F19MCPTools(t, env)
	runTier1F20LLMAdapters(t, env)
	runTier1F21AuditTelemetry(t, env)
	runTier1F22DeniedDemandBruteforce(t, env)
	runTier1F23Stage4Exclusions(t, env)
}

func runTier1F01RBAC(t *testing.T, env *e2eEnv) {
	t.Run("T1-F01-01_ReaderWithAgAllReceivesOnlyAllowedDocs", func(t *testing.T) {
		resp, m := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli-f01"), map[string]any{
			"query":     "billing-core ротация ключей",
			"top_k":     10,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		pd := strVal(m, "policy_decision")
		if pd != "allow" && pd != "partial_deny" {
			t.Fatalf("expected allow|partial_deny, got %q", pd)
		}
		for _, hit := range sliceMapVal(m, "hits") {
			if strVal(hit, "document_id") == env.secretDocID || strVal(hit, "document_id") == env.docGraphBridgeBID {
				t.Fatalf("denied doc leaked into uReader hits: %v", hit)
			}
		}
	})

	t.Run("T1-F01-02_AgentScopeIntersectionExcludesUploadSource", func(t *testing.T) {
		resp, m := env.retrieve(t, credsAgent(env.agDemoOnly.APIKey, env.uReader.ID, "cli-f01"), map[string]any{
			"query":     "E2E_V2_UPDATED service-alpha-" + env.runID,
			"top_k":     10,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		for _, hit := range sliceMapVal(m, "hits") {
			if strVal(hit, "source_id") == env.uploadSourceID {
				t.Fatalf("agDemoOnly leaked uploadSourceID hit: %v", hit)
			}
		}
	})

	t.Run("T1-F01-03_OwnerJWTIncludesOwnUploadedDocsWithoutExplicitACL", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uOwner.JWT), map[string]any{
			"query":      "service-alpha-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected owner to retrieve own uploaded doc without ACL")
		}
	})

	t.Run("T1-F01-04_AdminWithReaderRolePermittedContentAccess", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uAdminReader.JWT), map[string]any{
			"query":     "billing-core auth-gateway",
			"top_k":     5,
			"use_graph": false,
		})
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(m, "hits")) == 0 {
			t.Fatalf("expected uAdminReader (platform_admin+reader) to retrieve permitted docs")
		}
	})

	t.Run("T1-F01-05_ExplicitDocumentAllowGrantsSingleDocToReader2", func(t *testing.T) {
		aclID := env.createACL(t, "user", env.uReader2.ID, "document", env.onboardingDocID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})
		resp, m := env.retrieve(t, credsJWT(env.uReader2.JWT), map[string]any{
			"query":     "онбордингу auth-gateway billing-core",
			"top_k":     10,
			"use_graph": false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected uReader2 to retrieve explicitly allowed onboardingDoc")
		}
		for _, h := range hits {
			if strVal(h, "document_id") != env.onboardingDocID {
				t.Fatalf("uReader2 saw non-permitted document %s", strVal(h, "document_id"))
			}
		}
	})
}

func runTier1F02BM25(t *testing.T, env *e2eEnv) {
	t.Run("T1-F02-01_RussianKeywordMatchesBM25Channel", func(t *testing.T) {
		resp, m := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, ""), map[string]any{
			"query":      "командировочные расходы проживание",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected BM25 hits for Russian keyword query")
		}
		if !containsStr(sliceStrVal(hits[0], "channels"), "bm25") {
			t.Fatalf("expected bm25 in channels, got %v", hits[0]["channels"])
		}
	})

	t.Run("T1-F02-02_RussianMorphologicalInflectionSnowballStemmer", func(t *testing.T) {
		resp, m := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, ""), map[string]any{
			"query":      "командировок",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected Snowball Russian stemmer match for 'командировок'")
		}
	})

	t.Run("T1-F02-03_TechnicalIdentifierRanksADR001Top", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "billing-core payments-db",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 || strVal(hits[0], "document_id") != env.adrDocID {
			t.Fatalf("expected adr-001 at rank 0, got %v", hits)
		}
	})

	t.Run("T1-F02-04_SourceIDsRestrictsBM25Strictly", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "E2E_V2_UPDATED billing-core",
			"source_ids": []string{env.uploadSourceID},
			"top_k":      10,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		for _, h := range sliceMapVal(m, "hits") {
			if strVal(h, "source_id") != env.uploadSourceID {
				t.Fatalf("expected only uploadSourceID hits, got %s", strVal(h, "source_id"))
			}
		}
	})

	t.Run("T1-F02-05_TopKCapsAndSortsDescending", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "auth-gateway billing-core service-alpha-" + env.runID,
			"top_k":     2,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) > 2 {
			t.Fatalf("expected <= 2 hits, got %d", len(hits))
		}
		for i := 1; i < len(hits); i++ {
			if floatVal(hits[i], "score") > floatVal(hits[i-1], "score") {
				t.Fatalf("hits not sorted descending by score: %v > %v", hits[i]["score"], hits[i-1]["score"])
			}
		}
	})
}

func runTier1F03Vector(t *testing.T, env *e2eEnv) {
	t.Run("T1-F03-01_SemanticParaphraseOrGracefulFallback", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "правила оплаты гостиницы и суточных в деловой поездке",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		strategy := strVal(m, "strategy")
		if env.cfg.ExpectVector == "true" && strategy != "tri_hybrid" {
			t.Fatalf("RAGHUB_E2E_EXPECT_VECTOR=true but got strategy=%q", strategy)
		}
		if strategy != "tri_hybrid" && strategy != "bm25_graph_fallback" {
			t.Fatalf("unexpected strategy %q", strategy)
		}
		if strategy == "tri_hybrid" {
			hits := sliceMapVal(m, "hits")
			if len(hits) == 0 {
				t.Fatalf("expected semantic hits in tri_hybrid mode")
			}
		}
	})

	t.Run("T1-F03-02_MultiChunkDocumentRanksRelevantChunkFirst", func(t *testing.T) {
		longBody := "# Section Alpha\n\nUnrelated boilerplate paragraph about gardening and meteorology.\n\n" +
			strings.Repeat("General filler sentence for chunk splitting and overlap verification. ", 18) +
			"\n\n# Section Vector Target\n\nKubernetes ingress controller mTLS rotation procedure for cluster-zero-" + env.runID + ".\n"
		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			"e2e-multichunk-"+env.runID+".md", "text/markdown", "e2e-multichunk-"+env.runID+".md", longBody, nil)
		aclID := env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "Kubernetes ingress mTLS cluster-zero-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 || !strings.Contains(strVal(hits[0], "text"), "cluster-zero-"+env.runID) {
			t.Fatalf("expected relevant chunk first, got %v", hits)
		}
	})

	t.Run("T1-F03-03_SourceFilterAppliesInVectorPreFilter", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "платёжный шлюз mTLS",
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		for _, h := range sliceMapVal(m, "hits") {
			if strVal(h, "source_id") != env.uploadSourceID {
				t.Fatalf("source filter leaked %s", strVal(h, "source_id"))
			}
		}
	})

	t.Run("T1-F03-04_NewlyUploadedDocImmediatelySearchable", func(t *testing.T) {
		marker := "instant-search-" + env.runID
		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			marker+".md", "text/markdown", marker+".md", "# Instant\n\nToken "+marker+" indexed immediately.", nil)
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
		})
		resp, m := env.retrieve(t, credsJWT(env.uOwner.JWT), map[string]any{
			"query":      marker,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      3,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(m, "hits")) == 0 {
			t.Fatalf("expected newly uploaded doc %s to be immediately searchable", docID)
		}
	})

	t.Run("T1-F03-05_DBUniformEmbeddingModelAndDim", func(t *testing.T) {
		if env.db == nil || env.db.pool == nil {
			t.Skip("DB pool unavailable")
		}
		rows, err := env.db.pool.Query(context.Background(),
			`SELECT DISTINCT embedding_model, embedding_dim FROM chunks WHERE document_id = $1::uuid`, env.docGraphAID)
		if err != nil {
			t.Fatalf("query chunk embedding metadata: %v", err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var model string
			var dim int
			if err := rows.Scan(&model, &dim); err != nil {
				t.Fatalf("scan embedding meta: %v", err)
			}
			count++
		}
		if count != 1 {
			t.Fatalf("expected exactly 1 uniform (embedding_model, embedding_dim) tuple for doc, got %d", count)
		}
	})
}

func runTier1F04Graph(t *testing.T, env *e2eEnv) {
	t.Run("T1-F04-01_RetrieveWithUseGraphPopulatesNodesAndEdges", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "billing-core auth-gateway",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		g := mapVal(m, "graph")
		if len(sliceMapVal(g, "nodes")) == 0 || len(sliceMapVal(g, "edges")) == 0 {
			t.Fatalf("expected populated graph nodes & edges, got %v", g)
		}
	})

	t.Run("T1-F04-02_ExploreByEntityName1Hop", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "auth-gateway",
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("graph explore failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		g := mustJSONMap(t, resp.Body)
		if len(sliceMapVal(g, "nodes")) == 0 {
			t.Fatalf("expected nodes for auth-gateway, got %s", string(resp.Body))
		}
	})

	t.Run("T1-F04-03_ExploreByEntityName2HopsWithinAllowedDocs", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "billing-core",
			"hops":        2,
		})
		if err != nil {
			t.Fatalf("graph explore 2 hops failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		g := mustJSONMap(t, resp.Body)
		for _, ed := range sliceMapVal(g, "edges") {
			if strVal(ed, "document_id") == env.secretDocID {
				t.Fatalf("2-hop graph leaked restricted secretDocID edge: %v", ed)
			}
		}
	})

	t.Run("T1-F04-04_ExploreByDocumentID", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"document_id": env.adrDocID,
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("graph explore by document_id failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		g := mustJSONMap(t, resp.Body)
		if len(sliceMapVal(g, "edges")) == 0 {
			t.Fatalf("expected edges for adrDocID %s", env.adrDocID)
		}
	})

	t.Run("T1-F04-05_AbbreviationCanonicalizationAliasOf", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "ДКП",
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("graph explore alias failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		g := mustJSONMap(t, resp.Body)
		if len(sliceMapVal(g, "nodes")) == 0 {
			t.Fatalf("expected canonicalized alias_of nodes for ДКП, got %s", string(resp.Body))
		}
	})
}

func runTier1F05RRFRerank(t *testing.T, env *e2eEnv) {
	t.Run("T1-F05-01_RerankAppliedAndTopScorePositive", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "billing-core",
			"top_k":     5,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		if !boolVal(m, "rerank_applied") || floatVal(m, "top_score") <= 0 {
			t.Fatalf("expected rerank_applied=true and top_score>0, got %v", m)
		}
	})

	t.Run("T1-F05-02_HeadingMatchOutranksBodyOnly", func(t *testing.T) {
		headingDoc := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			"e2e-heading-win-"+env.runID+".md", "text/markdown", "e2e-heading-win-"+env.runID+".md",
			"# QuantumLedger-"+env.runID+"\n\nQuantumLedger-"+env.runID+" primary architecture overview.", nil)
		bodyDoc := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			"e2e-body-only-"+env.runID+".md", "text/markdown", "e2e-body-only-"+env.runID+".md",
			"# General Notes\n\nBrief mention of QuantumLedger-"+env.runID+" in appendix.", nil)
		acl1 := env.createACL(t, "user", env.uReader.ID, "document", headingDoc, []string{"read", "search"}, "allow")
		acl2 := env.createACL(t, "user", env.uReader.ID, "document", bodyDoc, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+headingDoc, credsJWT(env.uOwner.JWT), nil)
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+bodyDoc, credsJWT(env.uOwner.JWT), nil)
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+acl1, credsJWT(env.uAdmin.JWT), nil)
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+acl2, credsJWT(env.uAdmin.JWT), nil)
		})

		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "QuantumLedger-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) < 2 || strVal(hits[0], "document_id") != headingDoc {
			t.Fatalf("expected heading doc %s ranked first, got %v", headingDoc, hits)
		}
	})

	t.Run("T1-F05-03_MultiChannelMatchCarriesCombinedChannels", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "billing-core auth-gateway",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected hits for multi-channel query")
		}
		if len(sliceStrVal(hits[0], "channels")) == 0 {
			t.Fatalf("expected non-empty channels on top hit")
		}
	})

	t.Run("T1-F05-04_VersionNumReflectsCurrentVersion2", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "E2E_V2_UPDATED",
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected hit for v2 PDF content")
		}
		if intVal(hits[0], "version_num") != 2 {
			t.Fatalf("expected version_num=2, got %v", hits[0]["version_num"])
		}
	})

	t.Run("T1-F05-05_GibberishQueryYieldsIsNoAnswer", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "zzzxxyyqqw998877nonexistent",
			"top_k":     5,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		if !boolVal(m, "is_no_answer") || len(sliceMapVal(m, "hits")) != 0 || floatVal(m, "top_score") != 0 {
			t.Fatalf("expected is_no_answer=true, hits=[], top_score=0; got %v", m)
		}
	})
}

func setupFallbackSourceFixture(t *testing.T, env *e2eEnv) (string, string) {
	t.Helper()
	ctx := context.Background()
	srcResp, err := env.client.doJSON(ctx, http.MethodPost, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), map[string]any{
		"name":        "e2e-fallback-src-" + env.runID,
		"source_type": "upload",
		"config":      map[string]any{},
	})
	if err != nil {
		t.Fatalf("create fallback source failed: %v", err)
	}
	mustStatus(t, srcResp, http.StatusCreated, http.StatusOK)
	srcID := strVal(mustJSONMap(t, srcResp.Body), "id")

	docBody := fmt.Sprintf("# Fallback Probe %s\n\nComponent `fb-alpha-%s` connects `fb-beta-%s`. Contact phone %s.",
		env.runID, env.runID, env.runID, synthPhone)
	docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), srcID,
		"e2e-fallback-"+env.runID+".md", "text/markdown", "e2e-fallback-"+env.runID+".md", docBody, []string{"PII_PHONE"})
	aclID := env.createACL(t, "user", env.uReader.ID, "source", srcID, []string{"read", "search"}, "allow")

	if env.db != nil && env.db.pool != nil {
		if _, err := env.db.pool.Exec(ctx,
			`UPDATE chunks SET embedding_model = 'mismatched-test-model', embedding_dim = 768, embedding = NULL WHERE document_id = $1::uuid`,
			docID); err != nil {
			t.Fatalf("force mismatched embedding metadata: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/admin/sources/"+srcID, credsJWT(env.uAdmin.JWT), nil)
	})
	return srcID, docID
}

func runTier1F06Fallback(t *testing.T, env *e2eEnv) {
	srcID, docID := setupFallbackSourceFixture(t, env)

	t.Run("T1-F06-01_ModelMismatchTriggersBM25GraphFallback", func(t *testing.T) {
		if env.db == nil {
			t.Skip("DB pool unavailable to force model mismatch")
		}
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "fb-alpha-" + env.runID,
			"source_ids": []string{srcID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		if strVal(m, "strategy") != "bm25_graph_fallback" {
			t.Fatalf("expected bm25_graph_fallback, got %q", strVal(m, "strategy"))
		}
	})

	t.Run("T1-F06-02_FallbackReturnsBM25AndGraphHits", func(t *testing.T) {
		if env.db == nil {
			t.Skip("DB pool unavailable")
		}
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "fb-alpha-" + env.runID,
			"source_ids": []string{srcID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(m, "hits")) == 0 {
			t.Fatalf("expected hits in bm25_graph_fallback mode")
		}
	})

	t.Run("T1-F06-03_FallbackEnforcesRBACPreFilter", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader2.JWT), map[string]any{
			"query":      "fb-alpha-" + env.runID,
			"source_ids": []string{srcID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(m, "hits")) != 0 || strVal(m, "policy_decision") != "deny" {
			t.Fatalf("expected RBAC deny for uReader2 on fallback source, got %v", m)
		}
	})

	t.Run("T1-F06-04_FallbackAppliesOnTheFlyDLP", func(t *testing.T) {
		if env.db == nil {
			t.Skip("DB pool unavailable")
		}
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "fb-alpha-" + env.runID,
			"source_ids": []string{srcID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F06-04", string(resp.Body), synthPhone)
		_ = docID
		if len(sliceMapVal(m, "hits")) == 0 {
			t.Fatalf("expected masked hit")
		}
	})

	t.Run("T1-F06-05_AnswerWorksDuringFallback", func(t *testing.T) {
		if env.db == nil {
			t.Skip("DB pool unavailable")
		}
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "fb-alpha-" + env.runID,
			"source_ids": []string{srcID},
			"top_k":      5,
			"use_graph":  true,
		})
		mustStatus(t, resp, http.StatusOK)
		strat := strVal(m, "retrieval_strategy")
		if strat == "" {
			strat = strVal(m, "strategy")
		}
		if strat != "bm25_graph_fallback" {
			t.Fatalf("expected retrieval_strategy=bm25_graph_fallback, got %q", strat)
		}
		assertNoSecrets(t, "T1-F06-05", string(resp.Body), synthPhone)
	})
}

func runTier1F07DLP(t *testing.T, env *e2eEnv) {
	t.Run("T1-F07-01_MasksPhoneAndEmailInADR001", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "Иван Петров контакты биллинга",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F07-01", string(resp.Body), synthPhone, synthDemoEmail)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected ADR-001 hit")
		}
	})

	t.Run("T1-F07-02_MasksSNILSAndINNInTravelExpenses", func(t *testing.T) {
		resp, _ := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "СНИЛС ИНН командировочные расходы",
			"source_ids": []string{env.demoSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F07-02", string(resp.Body), synthSNILS, synthINN)
	})

	t.Run("T1-F07-03_GlobalSafetyNetMasksUnflaggedCardAndJWT", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F07-03", string(resp.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 || !strings.Contains(strVal(hits[0], "text"), synthCardTail) || !strings.Contains(strVal(hits[0], "text"), "[JWT_TOKEN]") {
			t.Fatalf("expected mask_tail (%s) and [JWT_TOKEN], got %v", synthCardTail, hits)
		}
	})

	t.Run("T1-F07-04_QueryWithPIIRedactedInAudit", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "найди карту " + synthCardNum,
			"top_k":     3,
			"use_graph": false,
		})
		mustStatus(t, resp, http.StatusOK)
		reqID := strVal(m, "request_id")
		assertUUID(t, "request_id", reqID)

		auditResp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+reqID, credsJWT(env.uSec.JWT), nil)
		if err != nil {
			t.Fatalf("GET audit detail failed: %v", err)
		}
		mustStatus(t, auditResp, http.StatusOK)
		assertNoSecrets(t, "T1-F07-04", string(auditResp.Body), synthCardNum)
		rec := extractAuditRecord(mustJSONMap(t, auditResp.Body))
		if !strings.Contains(strVal(rec, "query_text_redacted"), synthCardTail) {
			t.Fatalf("expected masked tail in query_text_redacted, got %q", strVal(rec, "query_text_redacted"))
		}
	})

	t.Run("T1-F07-05_DLPTestValidatesAll4Actions", func(t *testing.T) {
		actions := []struct {
			action string
			label  string
			expect string
		}{
			{"mask_tail", "", "5678"},
			{"redact", "", ""},
			{"label", "[CUSTOM_LBL]", "[CUSTOM_LBL]"},
			{"hash", "", "[HASH_CODE_"},
		}
		var firstHash string
		for _, tc := range actions {
			rule := map[string]any{
				"name":        "Test-" + tc.action,
				"flag_code":   "HASH_CODE",
				"pattern_re2": `SECRET-[0-9]{4}-5678`,
				"action":      tc.action,
			}
			if tc.label != "" {
				rule["label_text"] = tc.label
			}
			resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/dlp/test", credsJWT(env.uSec.JWT), map[string]any{
				"sample_text": "val=SECRET-1234-5678",
				"rule":        rule,
			})
			if err != nil {
				t.Fatalf("POST /v1/dlp/test failed: %v", err)
			}
			mustStatus(t, resp, http.StatusOK)
			m := mustJSONMap(t, resp.Body)
			if !boolVal(m, "valid") {
				t.Fatalf("expected valid=true for %s, got %v", tc.action, m)
			}
			sanitized := strVal(m, "sanitized_text")
			assertNoSecrets(t, "T1-F07-05-"+tc.action, sanitized, "SECRET-1234-5678")
			if tc.expect != "" && !strings.Contains(sanitized, tc.expect) {
				t.Fatalf("action %s expected %q in %q", tc.action, tc.expect, sanitized)
			}
			if tc.action == "hash" {
				firstHash = sanitized
				resp2, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/dlp/test", credsJWT(env.uSec.JWT), map[string]any{
					"sample_text": "val=SECRET-1234-5678",
					"rule":        rule,
				})
				mustStatus(t, resp2, http.StatusOK)
				if strVal(mustJSONMap(t, resp2.Body), "sanitized_text") != firstHash {
					t.Fatalf("expected deterministic hash across calls")
				}
			}
		}
	})
}

func runTier1F08Retrieve(t *testing.T, env *e2eEnv) {
	t.Run("T1-F08-01_APIKeyRetrieveSchemaAndSpans", func(t *testing.T) {
		resp, m := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "sdk-test"), map[string]any{
			"query":     "billing-core",
			"top_k":     5,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		assertUUID(t, "request_id", strVal(m, "request_id"))
		if mapVal(m, "spans_ms") == nil {
			t.Fatalf("expected spans_ms in RetrieveResult")
		}
		if mapVal(m, "graph") == nil {
			t.Fatalf("expected graph in RetrieveResult")
		}
	})

	t.Run("T1-F08-02_BearerJWTRetrieveSucceeds", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "billing-core",
			"top_k":     5,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		assertUUID(t, "request_id", strVal(m, "request_id"))
	})

	t.Run("T1-F08-03_HitsContainAllRequiredFields", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "billing-core",
			"top_k":     3,
			"use_graph": false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected >= 1 hit")
		}
		h := hits[0]
		for _, k := range []string{"chunk_id", "document_id", "document_title", "source_id", "version_num", "text", "score", "channels"} {
			if _, ok := h[k]; !ok {
				t.Fatalf("hit missing required key %q: %v", k, h)
			}
		}
	})

	t.Run("T1-F08-04_PDFHitIncludes1BasedPageNumber", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "E2E_V2_UPDATED",
			"source_ids": []string{env.uploadSourceID},
			"top_k":      3,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		hits := sliceMapVal(m, "hits")
		if len(hits) == 0 {
			t.Fatalf("expected PDF hit")
		}
		if intVal(hits[0], "page_number") < 1 {
			t.Fatalf("expected 1-based page_number on PDF hit, got %v", hits[0]["page_number"])
		}
	})

	t.Run("T1-F08-05_UseGraphFalseSkipsGraphEdges", func(t *testing.T) {
		resp, m := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "billing-core",
			"top_k":     5,
			"use_graph": false,
		})
		mustStatus(t, resp, http.StatusOK)
		edges := sliceMapVal(mapVal(m, "graph"), "edges")
		if len(edges) != 0 {
			t.Fatalf("expected empty graph.edges when use_graph=false, got %d", len(edges))
		}
	})
}

func runTier1F09Answer(t *testing.T, env *e2eEnv) {
	t.Run("T1-F09-01_OfflineExtractiveAnswerWithCitations", func(t *testing.T) {
		resp, m := env.answer(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{
			"query":     "какие лимиты на проживание и суточные?",
			"top_k":     5,
			"use_graph": true,
		})
		mustStatus(t, resp, http.StatusOK)
		if strVal(m, "answer") == "" {
			t.Fatalf("expected non-empty answer, got %v", m)
		}
		if len(sliceMapVal(m, "citations")) == 0 {
			t.Fatalf("expected non-empty citations, got %v", m)
		}
		if strVal(m, "llm_model") == "" {
			t.Fatalf("expected non-empty llm_model")
		}
	})

	t.Run("T1-F09-02_AnswerAndCitationsContainNoRawPII", func(t *testing.T) {
		resp, _ := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F09-02", string(resp.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)
	})

	t.Run("T1-F09-03_AnswerCitationsIncludePDFVersionAndPage", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "E2E_V2_UPDATED",
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, resp, http.StatusOK)
		cits := sliceMapVal(m, "citations")
		if len(cits) == 0 {
			t.Fatalf("expected PDF citation in /v1/answer")
		}
		if intVal(cits[0], "version_num") != 2 && !strings.Contains(strVal(m, "answer"), "v2") {
			t.Fatalf("expected version 2 reference in citation/answer: %v", m)
		}
	})

	t.Run("T1-F09-04_AnswerSupportsBothJWTAndAPIKey", func(t *testing.T) {
		r1, _ := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{"query": "auth-gateway"})
		mustStatus(t, r1, http.StatusOK)
		r2, _ := env.answer(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{"query": "auth-gateway"})
		mustStatus(t, r2, http.StatusOK)
	})

	t.Run("T1-F09-05_AnswerNoMatchReturnsIsNoAnswerAndEmptyCitations", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query": "zzzxxyyqqw998877nonexistent",
		})
		mustStatus(t, resp, http.StatusOK)
		if !boolVal(m, "is_no_answer") || len(sliceMapVal(m, "citations")) != 0 {
			t.Fatalf("expected is_no_answer=true and citations=[], got %v", m)
		}
	})
}

func runTier1F10GetDocument(t *testing.T, env *e2eEnv) {
	t.Run("T1-F10-01_FetchCurrentDocViaAPIKeyMasked", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet,
			"/v1/documents/"+env.docUnflaggedSecretID, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), nil)
		if err != nil {
			t.Fatalf("GET /v1/documents/{id} failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F10-01", string(resp.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)
		m := mustJSONMap(t, resp.Body)
		if strVal(m, "content") == "" {
			t.Fatalf("expected non-empty masked content")
		}
	})

	t.Run("T1-F10-02_FetchHistoricalVersion1AfterV2Update", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet,
			"/v1/documents/"+env.docMultiPageID+"?version=1", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET ?version=1 failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		m := mustJSONMap(t, resp.Body)
		if intVal(m, "version_num") != 1 || !strings.Contains(strVal(m, "content"), "E2E_PAGE_ONE_ALPHA") {
			t.Fatalf("expected v1 content E2E_PAGE_ONE_ALPHA, got %s", string(resp.Body))
		}
		if strings.Contains(strVal(m, "content"), "E2E_V2_UPDATED") {
			t.Fatalf("v1 response leaked v2 content")
		}
	})

	t.Run("T1-F10-03_FetchPhysicalPage2OfVersion1", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet,
			"/v1/documents/"+env.docMultiPageID+"?version=1&page=2", credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), nil)
		if err != nil {
			t.Fatalf("GET ?version=1&page=2 failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		m := mustJSONMap(t, resp.Body)
		content := strVal(m, "content")
		if intVal(m, "page") != 2 || intVal(m, "total_pages") != 2 || !strings.Contains(content, "E2E_PAGE_TWO_BETA") {
			t.Fatalf("expected page 2/2 with E2E_PAGE_TWO_BETA, got %s", string(resp.Body))
		}
		if strings.Contains(content, "E2E_PAGE_ONE_ALPHA") {
			t.Fatalf("page=2 slice leaked page 1 text")
		}
	})

	t.Run("T1-F10-04_DLPAppliesToHistoricalPage1", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet,
			"/v1/documents/"+env.docMultiPageID+"?version=1&page=1", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET ?version=1&page=1 failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F10-04", string(resp.Body), synthSNILS2)
	})

	t.Run("T1-F10-05_GetDocumentViaReaderJWT", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet,
			"/v1/documents/"+env.adrDocID, credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/documents/{adr} failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F10-05", string(resp.Body), synthPhone, synthDemoEmail)
	})
}

func runTier1F11Sources(t *testing.T, env *e2eEnv) {
	t.Run("T1-F11-01_ReaderWithAgAllSeesDemoSource", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/sources", credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), nil)
		if err != nil {
			t.Fatalf("GET /v1/sources failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		found := false
		for _, it := range sliceMapVal(mustJSONMap(t, resp.Body), "items") {
			if strVal(it, "id") == env.demoSourceID {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected demoSourceID %s in GET /v1/sources", env.demoSourceID)
		}
	})

	t.Run("T1-F11-02_AgDemoOnlySeesOnlyDemoSource", func(t *testing.T) {
		aclID := env.createACL(t, "user", env.uReader.ID, "source", env.uploadSourceID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/sources", credsAgent(env.agDemoOnly.APIKey, env.uReader.ID, "cli"), nil)
		if err != nil {
			t.Fatalf("GET /v1/sources agDemoOnly failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		for _, it := range sliceMapVal(mustJSONMap(t, resp.Body), "items") {
			if strVal(it, "id") == env.uploadSourceID {
				t.Fatalf("agDemoOnly leaked uploadSourceID %s", env.uploadSourceID)
			}
		}
	})

	t.Run("T1-F11-03_ReaderJWTListsPermittedSources", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/sources", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/sources JWT failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected >= 1 permitted source for uReader")
		}
	})

	t.Run("T1-F11-04_SourcesOmitConfigEncrypted", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/sources", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/sources failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if strings.Contains(string(resp.Body), "config_encrypted") {
			t.Fatalf("config_encrypted leaked in GET /v1/sources")
		}
	})

	t.Run("T1-F11-05_SoftDeletedSourceVanishesImmediately", func(t *testing.T) {
		srcResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), map[string]any{
			"name":        "e2e-ephem-src-" + env.runID,
			"source_type": "upload",
			"config":      map[string]any{},
		})
		mustStatus(t, srcResp, http.StatusCreated, http.StatusOK)
		ephemSrcID := strVal(mustJSONMap(t, srcResp.Body), "id")
		aclID := env.createACL(t, "user", env.uReader.ID, "source", ephemSrcID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		delResp, _ := env.client.doJSON(context.Background(), http.MethodDelete, "/v1/admin/sources/"+ephemSrcID, credsJWT(env.uAdmin.JWT), nil)
		mustStatus(t, delResp, http.StatusOK)

		listResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/sources", credsJWT(env.uReader.JWT), nil)
		mustStatus(t, listResp, http.StatusOK)
		for _, it := range sliceMapVal(mustJSONMap(t, listResp.Body), "items") {
			if strVal(it, "id") == ephemSrcID {
				t.Fatalf("soft-deleted source %s still returned by GET /v1/sources", ephemSrcID)
			}
		}
	})
}

func runTier1F12GraphExplore(t *testing.T, env *e2eEnv) {
	t.Run("T1-F12-01_ExploreByEntityName", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "service-alpha-" + env.runID,
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("POST /v1/graph/explore failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		m := mustJSONMap(t, resp.Body)
		if len(sliceMapVal(m, "nodes")) == 0 || len(sliceMapVal(m, "edges")) == 0 {
			t.Fatalf("expected nodes & edges for service-alpha, got %s", string(resp.Body))
		}
	})

	t.Run("T1-F12-02_ExploreByDocumentID", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"document_id": env.docGraphAID,
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("POST /v1/graph/explore failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "edges")) == 0 {
			t.Fatalf("expected edges for docGraphAID")
		}
	})

	t.Run("T1-F12-03_Explore2HopsExpansion", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "auth-gateway",
			"hops":        2,
		})
		if err != nil {
			t.Fatalf("POST /v1/graph/explore 2 hops failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "nodes")) == 0 {
			t.Fatalf("expected 2-hop nodes")
		}
	})

	t.Run("T1-F12-04_ExploreSupportsAPIKeyAndJWT", func(t *testing.T) {
		r1, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{
			"entity_name": "billing-core",
			"hops":        1,
		})
		if err != nil {
			t.Fatalf("graph explore APIKey failed: %v", err)
		}
		mustStatus(t, r1, http.StatusOK)
	})

	t.Run("T1-F12-05_AllEdgesBelongToPermittedDocsOnly", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "bridge-token-" + env.runID,
			"hops":        2,
		})
		if err != nil {
			t.Fatalf("graph explore failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		for _, ed := range sliceMapVal(mustJSONMap(t, resp.Body), "edges") {
			docID := strVal(ed, "document_id")
			if docID == env.docGraphBridgeBID || docID == env.secretDocID {
				t.Fatalf("restricted doc edge %s leaked in graph explore", docID)
			}
		}
	})
}

func runTier1F13Feedback(t *testing.T, env *e2eEnv) {
	_, ret := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "billing-core"})
	reqID1 := strVal(ret, "request_id")
	_, ret2 := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{"query": "auth-gateway"})
	reqID2 := strVal(ret2, "request_id")

	t.Run("T1-F13-01_HelpfulFeedbackPersistsInAudit", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/feedback", credsJWT(env.uReader.JWT), map[string]any{
			"request_id": reqID1,
			"feedback":   "helpful",
			"comment":    "Clear citation",
		})
		if err != nil {
			t.Fatalf("POST /v1/feedback failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		aud, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+reqID1, credsJWT(env.uSec.JWT), nil)
		mustStatus(t, aud, http.StatusOK)
		rec := extractAuditRecord(mustJSONMap(t, aud.Body))
		if strVal(rec, "feedback") != "helpful" {
			t.Fatalf("expected feedback=helpful in audit, got %v", rec)
		}
	})

	t.Run("T1-F13-02_UnhelpfulFeedbackPersists", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/feedback", credsJWT(env.uReader.JWT), map[string]any{
			"request_id": reqID2,
			"feedback":   "unhelpful",
			"comment":    "Missing details",
		})
		if err != nil {
			t.Fatalf("POST /v1/feedback unhelpful failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
	})

	t.Run("T1-F13-03_FeedbackCommentMaskedByDLP", func(t *testing.T) {
		_, r3 := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "auth-gateway"})
		reqID3 := strVal(r3, "request_id")
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/feedback", credsJWT(env.uReader.JWT), map[string]any{
			"request_id": reqID3,
			"feedback":   "helpful",
			"comment":    "Call me at " + synthPhone + " or " + synthEmail,
		})
		if err != nil {
			t.Fatalf("POST /v1/feedback DLP failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		aud, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+reqID3, credsJWT(env.uSec.JWT), nil)
		mustStatus(t, aud, http.StatusOK)
		assertNoSecrets(t, "T1-F13-03", string(aud.Body), synthPhone, synthEmail)
	})

	t.Run("T1-F13-04_FeedbackViaAPIKey", func(t *testing.T) {
		_, r4 := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{"query": "onboarding"})
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/feedback", credsAgent(env.agAll.APIKey, env.uReader.ID, "cli"), map[string]any{
			"request_id": strVal(r4, "request_id"),
			"feedback":   "helpful",
		})
		if err != nil {
			t.Fatalf("feedback APIKey failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
	})

	t.Run("T1-F13-05_FeedbackViaJWT", func(t *testing.T) {
		_, r5 := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "onboarding"})
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/feedback", credsJWT(env.uReader.JWT), map[string]any{
			"request_id": strVal(r5, "request_id"),
			"feedback":   "unhelpful",
		})
		if err != nil {
			t.Fatalf("feedback JWT failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
	})
}

func runTier1F14AdminSources(t *testing.T, env *e2eEnv) {
	t.Run("T1-F14-01_ListAdminSourcesOmitsSecrets", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/admin/sources failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if strings.Contains(string(resp.Body), "config_encrypted") || len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("unexpected /v1/admin/sources response: %s", string(resp.Body))
		}
	})

	t.Run("T1-F14-02_CreateAdminSource201", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), map[string]any{
			"name":        "e2e-admin-src-" + env.runID,
			"source_type": "upload",
			"config":      map[string]any{},
		})
		if err != nil {
			t.Fatalf("POST /v1/admin/sources failed: %v", err)
		}
		mustStatus(t, resp, http.StatusCreated, http.StatusOK)
		id := strVal(mustJSONMap(t, resp.Body), "id")
		assertUUID(t, "source.id", id)
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/admin/sources/"+id, credsJWT(env.uAdmin.JWT), nil)
		})
	})

	t.Run("T1-F14-03_PatchSourcePreservesEncryptedConfig", func(t *testing.T) {
		createResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), map[string]any{
			"name":        "e2e-patch-src-" + env.runID,
			"source_type": "demo_seed",
			"config":      map[string]any{"token": "demo-secret-value"},
		})
		mustStatus(t, createResp, http.StatusCreated, http.StatusOK)
		srcID := strVal(mustJSONMap(t, createResp.Body), "id")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/admin/sources/"+srcID, credsJWT(env.uAdmin.JWT), nil)
		})

		patchResp, _ := env.client.doJSON(context.Background(), http.MethodPatch, "/v1/admin/sources/"+srcID, credsJWT(env.uAdmin.JWT), map[string]any{
			"name": "e2e-patch-src-renamed-" + env.runID,
		})
		mustStatus(t, patchResp, http.StatusOK)

		testResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources/"+srcID+"/test", credsJWT(env.uAdmin.JWT), nil)
		mustStatus(t, testResp, http.StatusOK)
	})

	t.Run("T1-F14-04_TestBrowseAndSyncDemoSeedSource", func(t *testing.T) {
		if env.demoSourceID == "" {
			t.Skip("demoSourceID missing")
		}
		rTest, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources/"+env.demoSourceID+"/test", credsJWT(env.uAdmin.JWT), nil)
		mustStatus(t, rTest, http.StatusOK)

		rBrowse, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources/browse", credsJWT(env.uAdmin.JWT), map[string]any{
			"source_id":   env.demoSourceID,
			"source_type": "demo_seed",
		})
		mustStatus(t, rBrowse, http.StatusOK)

		rSync, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources/"+env.demoSourceID+"/sync", credsJWT(env.uAdmin.JWT), nil)
		mustStatus(t, rSync, http.StatusOK, http.StatusAccepted)
	})

	t.Run("T1-F14-05_DeleteSourceCascadesSoftDeleteToDocs", func(t *testing.T) {
		srcResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources", credsJWT(env.uAdmin.JWT), map[string]any{
			"name":        "e2e-cascade-src-" + env.runID,
			"source_type": "upload",
			"config":      map[string]any{},
		})
		mustStatus(t, srcResp, http.StatusCreated, http.StatusOK)
		srcID := strVal(mustJSONMap(t, srcResp.Body), "id")

		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), srcID, "cascade.md", "text/markdown", "cascade.md", "# Cascade\n\nMarker cascade-"+env.runID, nil)
		aclID := env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		delResp, _ := env.client.doJSON(context.Background(), http.MethodDelete, "/v1/admin/sources/"+srcID, credsJWT(env.uAdmin.JWT), nil)
		mustStatus(t, delResp, http.StatusOK)

		getDocResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+docID, credsJWT(env.uReader.JWT), nil)
		if getDocResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for cascaded soft-deleted doc, got %d", getDocResp.StatusCode)
		}
	})
}

func runTier1F15DocumentsCatalog(t *testing.T, env *e2eEnv) {
	t.Run("T1-F15-01_ListDocumentsMetadataOnlyZeroContent", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents", credsJWT(env.uAdmin.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/documents failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		body := string(resp.Body)
		assertNoSecrets(t, "T1-F15-01", body, synthCardNum, synthJWT, "raw_content", "content_text")
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected document metadata items")
		}
	})

	t.Run("T1-F15-02_ListDocumentVersionsReturnsV2AndV1", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docMultiPageID+"/versions", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET versions failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		items := sliceMapVal(mustJSONMap(t, resp.Body), "items")
		if len(items) < 2 {
			t.Fatalf("expected >= 2 versions, got %d", len(items))
		}
	})

	t.Run("T1-F15-03_GetDocumentChunksSanitizedForReader", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docUnflaggedSecretID+"/chunks", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET chunks failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F15-03", string(resp.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected >= 1 chunk")
		}
	})

	t.Run("T1-F15-04_GetDocumentGraphAndEntitiesRBACFiltered", func(t *testing.T) {
		rGraph, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docGraphAID+"/graph", credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET doc graph failed: %v", err)
		}
		mustStatus(t, rGraph, http.StatusOK)

		rEnt, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/entities?q=service-alpha-"+env.runID, credsJWT(env.uReader.JWT), nil)
		if err != nil {
			t.Fatalf("GET /v1/entities failed: %v", err)
		}
		mustStatus(t, rEnt, http.StatusOK)
		assertNoSecrets(t, "T1-F15-04", string(rEnt.Body), synthCardNum, synthJWT, synthAPIKey)
	})

	t.Run("T1-F15-05_UploadSoftDeleteTrashAndRestore", func(t *testing.T) {
		marker := "e2e-trash-restore-" + env.runID
		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			marker+".md", "text/markdown", marker+".md", "# Restore\n\nMarker "+marker, nil)
		aclID := env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		delResp, _ := env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, delResp, http.StatusOK)

		trashResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/trash", credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, trashResp, http.StatusOK)
		foundTrash := false
		for _, it := range sliceMapVal(mustJSONMap(t, trashResp.Body), "items") {
			if strVal(it, "id") == docID {
				foundTrash = true
			}
		}
		if !foundTrash {
			t.Fatalf("deleted doc %s not visible in /v1/documents/trash", docID)
		}

		resResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/documents/"+docID+"/restore", credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, resResp, http.StatusOK)

		retResp, retMap := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      marker,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, retResp, http.StatusOK)
		if len(sliceMapVal(retMap, "hits")) == 0 {
			t.Fatalf("restored doc %s not searchable again", docID)
		}
	})
}

func runTier1F16MonitoringSSE(t *testing.T, env *e2eEnv) {
	t.Run("T1-F16-01_DashboardKPIs", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/dashboard?hours=24", credsJWT(env.uAdmin.JWT), nil)
		if err != nil {
			t.Fatalf("GET dashboard failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		m := mustJSONMap(t, resp.Body)
		if !hasAnyKey(m, "total_requests") || !hasAnyKey(m, "p50_latency_ms", "p50_ms") || !hasAnyKey(m, "p95_latency_ms", "p95_ms") {
			t.Fatalf("dashboard missing expected KPI keys: %v", m)
		}
	})

	t.Run("T1-F16-02_AuditListAndDetailWaterfall", func(t *testing.T) {
		_, ret := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "billing-core"})
		reqID := strVal(ret, "request_id")

		listResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit?limit=10&offset=0", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, listResp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, listResp.Body), "items")) == 0 {
			t.Fatalf("expected non-empty /v1/monitoring/audit list")
		}

		detResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+reqID, credsJWT(env.uSec.JWT), nil)
		mustStatus(t, detResp, http.StatusOK)
		rec := extractAuditRecord(mustJSONMap(t, detResp.Body))
		if mapVal(rec, "spans_ms") == nil {
			t.Fatalf("expected spans_ms in audit detail: %v", rec)
		}
	})

	t.Run("T1-F16-03_DocumentStatsAndTopics", func(t *testing.T) {
		rStats, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/documents/stats?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, rStats, http.StatusOK)
		_ = mustJSONMap(t, rStats.Body)

		rTopics, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/topics?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, rTopics, http.StatusOK)
		_ = mustJSONMap(t, rTopics.Body)
	})

	t.Run("T1-F16-04_DeadKnowledgeAndKnowledgeGaps", func(t *testing.T) {
		rDead, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/dead-knowledge?days=30", credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, rDead, http.StatusOK)
		_ = mustJSONMap(t, rDead.Body)

		rGaps, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/knowledge-gaps?hours=24", credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, rGaps, http.StatusOK)
		_ = mustJSONMap(t, rGaps.Body)
	})

	t.Run("T1-F16-05_SSELiveAuditStreamEmitsEvent", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sub, status, hdr, err := env.client.openSSE(ctx, "/v1/monitoring/stream", credsJWT(env.uSec.JWT))
		if err != nil {
			t.Fatalf("openSSE failed (status=%d): %v", status, err)
		}
		defer sub.Close()
		if !strings.Contains(hdr.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("expected text/event-stream Content-Type, got %q", hdr.Get("Content-Type"))
		}

		// Trigger a retrieval event while subscribed
		_, _ = env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "sse-probe-" + env.runID})

		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev, ok := <-sub.Events:
				if !ok {
					t.Fatalf("SSE stream closed before delivering event")
				}
				if ev.Data != "" {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE live event within 3s")
			}
		}
	})
}

func runTier1F17OpenAPIDocs(t *testing.T, env *e2eEnv) {
	t.Run("T1-F17-01_OpenAPIYAMLValid31", func(t *testing.T) {
		resp, err := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		if err != nil {
			t.Fatalf("GET /openapi.yaml failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		body := string(resp.Body)
		if !strings.Contains(body, "openapi:") || !strings.Contains(body, "3.1.") || !strings.Contains(body, "paths:") {
			t.Fatalf("unexpected /openapi.yaml content: %s", truncateStr(body, 300))
		}
	})

	t.Run("T1-F17-02_SwaggerUIDocsHTML", func(t *testing.T) {
		resp, err := env.client.doRaw(context.Background(), http.MethodGet, "/docs", authCreds{}, "", nil)
		if err != nil {
			t.Fatalf("GET /docs failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		body := string(resp.Body)
		if !strings.Contains(strings.ToLower(resp.Headers.Get("Content-Type")), "text/html") || !strings.Contains(body, "/openapi.yaml") {
			t.Fatalf("unexpected /docs response: ct=%s body=%s", resp.Headers.Get("Content-Type"), truncateStr(body, 300))
		}
	})

	t.Run("T1-F17-03_OpenAPIContainsStage3Paths", func(t *testing.T) {
		resp, _ := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		mustStatus(t, resp, http.StatusOK)
		body := string(resp.Body)
		required := []string{"/v1/retrieve", "/v1/answer", "/v1/sources", "/v1/graph/explore", "/v1/feedback",
			"/v1/documents/{id}", "/v1/documents/upload", "/v1/monitoring/dashboard", "/v1/monitoring/stream",
			"/v1/security/denied-demand", "/mcp"}
		for _, p := range required {
			if !strings.Contains(body, p) {
				t.Fatalf("/openapi.yaml missing Stage 3 route %s", p)
			}
		}
	})

	t.Run("T1-F17-04_OpenAPIAndDocsAccessibleUnauthenticated", func(t *testing.T) {
		r1, _ := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		mustStatus(t, r1, http.StatusOK)
		r2, _ := env.client.doRaw(context.Background(), http.MethodGet, "/docs", authCreds{}, "", nil)
		mustStatus(t, r2, http.StatusOK)
	})

	t.Run("T1-F17-05_OpenAPIExcludesStage4Paths", func(t *testing.T) {
		resp, _ := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		mustStatus(t, resp, http.StatusOK)
		body := string(resp.Body)
		if strings.Contains(body, "/v1/copilot") || strings.Contains(body, "/v1/playground/simulate") {
			t.Fatalf("/openapi.yaml must not contain Stage 4 paths")
		}
	})
}

func runTier1F18MCPTransport(t *testing.T, env *e2eEnv) {
	creds := credsAgent(env.agAll.APIKey, env.uReader.ID, "mcp-cli")
	var sessionID string

	t.Run("T1-F18-01_MCPInitializeReturnsSessionAndProtocol", func(t *testing.T) {
		resp, sid, res, rpcErr, err := env.mcp.initialize(context.Background(), creds)
		if err != nil {
			t.Fatalf("MCP initialize failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if rpcErr != nil {
			t.Fatalf("MCP initialize RPC error: %+v", rpcErr)
		}
		pv := strVal(res, "protocolVersion")
		if pv != "2025-03-26" && pv != "2025-06-18" {
			t.Fatalf("unexpected MCP protocolVersion %q", pv)
		}
		if sid == "" {
			t.Fatalf("expected Mcp-Session-Id response header on initialize")
		}
		sessionID = sid
	})

	t.Run("T1-F18-02_MCPNotificationsInitialized202EmptyBody", func(t *testing.T) {
		resp, err := env.mcp.notificationsInitialized(context.Background(), creds, sessionID)
		if err != nil {
			t.Fatalf("MCP notifications/initialized failed: %v", err)
		}
		mustStatus(t, resp, http.StatusAccepted)
		if len(strings.TrimSpace(string(resp.Body))) != 0 {
			t.Fatalf("expected empty body on 202 notifications/initialized, got %q", string(resp.Body))
		}
	})

	t.Run("T1-F18-03_MCPPingReturnsEmptyResult", func(t *testing.T) {
		resp, rpc, err := env.mcp.callRPC(context.Background(), creds, sessionID, 99, "ping", map[string]any{})
		if err != nil {
			t.Fatalf("MCP ping failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if rpc.Error != nil {
			t.Fatalf("MCP ping returned error: %+v", rpc.Error)
		}
	})

	t.Run("T1-F18-04_MCPToolsListWorksStatelessly", func(t *testing.T) {
		resp, tools, rpcErr, err := env.mcp.toolsList(context.Background(), creds, "")
		if err != nil {
			t.Fatalf("MCP stateless tools/list failed: %v", err)
		}
		mustStatus(t, resp, http.StatusOK)
		if rpcErr != nil {
			t.Fatalf("tools/list RPC error: %+v", rpcErr)
		}
		if len(tools) != 4 {
			t.Fatalf("expected exactly 4 MCP tools, got %d: %v", len(tools), tools)
		}
	})

	t.Run("T1-F18-05_GetMCPReturns405MethodNotAllowed", func(t *testing.T) {
		resp, err := env.client.doJSON(context.Background(), http.MethodGet, "/mcp", creds, nil)
		if err != nil {
			t.Fatalf("GET /mcp failed: %v", err)
		}
		mustStatus(t, resp, http.StatusMethodNotAllowed)
	})
}

func runTier1F19MCPTools(t *testing.T, env *e2eEnv) {
	creds := credsAgent(env.agDemoOnly.APIKey, env.uReader.ID, "mcp-tools")

	t.Run("T1-F19-01_MCPListSourcesRespectsIntersection", func(t *testing.T) {
		resp, rpc, _, txt, isErr, err := env.mcp.toolsCall(context.Background(), creds, "", "list_sources", map[string]any{})
		if err != nil || rpc.Error != nil || isErr {
			t.Fatalf("list_sources failed: status=%d rpcErr=%+v isErr=%v err=%v", resp.StatusCode, rpc.Error, isErr, err)
		}
		mustStatus(t, resp, http.StatusOK)
		if !strings.Contains(txt, env.demoSourceID) || strings.Contains(txt, env.uploadSourceID) {
			t.Fatalf("expected only demoSourceID in list_sources, got %s", txt)
		}
	})

	t.Run("T1-F19-02_MCPSearchKnowledgeMaskedWithCitations", func(t *testing.T) {
		allCreds := credsAgent(env.agAll.APIKey, env.uReader.ID, "mcp-tools")
		resp, rpc, _, txt, isErr, err := env.mcp.toolsCall(context.Background(), allCreds, "", "search_knowledge", map[string]any{
			"query":     "e2e-unflagged-secret-" + env.runID,
			"top_k":     5,
			"use_graph": false,
		})
		if err != nil || rpc.Error != nil || isErr {
			t.Fatalf("search_knowledge failed: status=%d rpcErr=%+v isErr=%v err=%v", resp.StatusCode, rpc.Error, isErr, err)
		}
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F19-02", txt, synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)
		if !strings.Contains(txt, "request_id") || !strings.Contains(txt, "[JWT_TOKEN]") {
			t.Fatalf("expected request_id and masked [JWT_TOKEN] in search_knowledge output: %s", txt)
		}
	})

	t.Run("T1-F19-03_MCPExploreEntityGraphACLFiltered", func(t *testing.T) {
		allCreds := credsAgent(env.agAll.APIKey, env.uReader.ID, "mcp-tools")
		resp, rpc, _, txt, isErr, err := env.mcp.toolsCall(context.Background(), allCreds, "", "explore_entity_graph", map[string]any{
			"entity_name": "billing-core",
			"hops":        2,
		})
		if err != nil || rpc.Error != nil || isErr {
			t.Fatalf("explore_entity_graph failed: status=%d rpcErr=%+v isErr=%v err=%v", resp.StatusCode, rpc.Error, isErr, err)
		}
		mustStatus(t, resp, http.StatusOK)
		if strings.Contains(txt, env.secretDocID) {
			t.Fatalf("explore_entity_graph leaked secretDocID %s", env.secretDocID)
		}
	})

	t.Run("T1-F19-04_MCPGetDocumentSectionVersion1Page2", func(t *testing.T) {
		allCreds := credsAgent(env.agAll.APIKey, env.uReader.ID, "mcp-tools")
		resp, rpc, _, txt, isErr, err := env.mcp.toolsCall(context.Background(), allCreds, "", "get_document_section", map[string]any{
			"document_id": env.docMultiPageID,
			"version":     1,
			"page":        2,
		})
		if err != nil || rpc.Error != nil || isErr {
			t.Fatalf("get_document_section failed: status=%d rpcErr=%+v isErr=%v err=%v", resp.StatusCode, rpc.Error, isErr, err)
		}
		mustStatus(t, resp, http.StatusOK)
		if !strings.Contains(txt, "E2E_PAGE_TWO_BETA") || strings.Contains(txt, "E2E_PAGE_ONE_ALPHA") {
			t.Fatalf("expected only v1 page 2 text, got %s", txt)
		}
	})

	t.Run("T1-F19-05_MCPToolCallsRecordedInAuditRequests", func(t *testing.T) {
		audResp, err := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit?limit=30&offset=0", credsJWT(env.uSec.JWT), nil)
		if err != nil {
			t.Fatalf("GET audit failed: %v", err)
		}
		mustStatus(t, audResp, http.StatusOK)
		if !strings.Contains(string(audResp.Body), "mcp:") {
			t.Fatalf("expected mcp:<tool> audit entries in /v1/monitoring/audit, got %s", truncateStr(string(audResp.Body), 400))
		}
	})
}

func runTier1F20LLMAdapters(t *testing.T, env *e2eEnv) {
	t.Run("T1-F20-01_DefaultOfflineAnswerUsesExtractiveOrConfiguredLLM", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query": "адрес и контакты billing-core",
		})
		mustStatus(t, resp, http.StatusOK)
		model := strVal(m, "llm_model")
		if model == "" {
			t.Fatalf("expected non-empty llm_model")
		}
		if model == "extractive" && !boolVal(m, "fallback_used") {
			t.Fatalf("expected fallback_used=true when llm_model=extractive")
		}
	})

	t.Run("T1-F20-02_ExtractivePreservesInlineCitationsAndMasksPII", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
		})
		mustStatus(t, resp, http.StatusOK)
		assertNoSecrets(t, "T1-F20-02", string(resp.Body), synthCardNum, synthJWT, synthAPIKey)
		if len(sliceMapVal(m, "citations")) == 0 {
			t.Fatalf("expected citations in answer")
		}
	})

	t.Run("T1-F20-03_AnswerDTOHasTokenAndModelTelemetry", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query": "onboarding auth-gateway",
		})
		mustStatus(t, resp, http.StatusOK)
		for _, k := range []string{"llm_model", "tokens_in", "tokens_out", "fallback_used", "answer", "citations"} {
			if _, ok := m[k]; !ok {
				t.Fatalf("/v1/answer missing DTO field %q", k)
			}
		}
	})

	t.Run("T1-F20-04_ExtractiveHandlesMultiPagePDFCitations", func(t *testing.T) {
		resp, m := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "E2E_V2_UPDATED",
			"source_ids": []string{env.uploadSourceID},
		})
		mustStatus(t, resp, http.StatusOK)
		if strVal(m, "answer") == "" {
			t.Fatalf("expected non-empty answer for multi-page PDF")
		}
	})

	t.Run("T1-F20-05_AnswerNeverReturns5xxOnOfflineProfile", func(t *testing.T) {
		for _, q := range []string{"командировочные", "неизвестный запрос xyz987", "billing-core"} {
			resp, _ := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{"query": q})
			mustStatus(t, resp, http.StatusOK)
		}
	})
}

func runTier1F21AuditTelemetry(t *testing.T, env *e2eEnv) {
	t.Run("T1-F21-01_AuditRequestsRecordsSpansMS", func(t *testing.T) {
		_, ret := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "billing-core"})
		reqID := strVal(ret, "request_id")
		audResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+reqID, credsJWT(env.uSec.JWT), nil)
		mustStatus(t, audResp, http.StatusOK)
		rec := extractAuditRecord(mustJSONMap(t, audResp.Body))
		spans := mapVal(rec, "spans_ms")
		if spans == nil || !hasAnyKey(spans, "auth", "rbac", "bm25", "rerank", "dlp") {
			t.Fatalf("expected retrieval spans_ms keys, got %v", spans)
		}
	})

	t.Run("T1-F21-02_PermittedHitsIncrementDocumentStats", func(t *testing.T) {
		_, _ = env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": "billing-core payments-db"})
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/documents/stats?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected non-empty document stats after permitted retrieval")
		}
	})

	t.Run("T1-F21-03_MaskedOutputIncrementsDLPStats", func(t *testing.T) {
		_, _ = env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
		})
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/dlp/stats?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected non-empty DLP stats after masked retrieval")
		}
	})

	t.Run("T1-F21-04_AsyncDeniedDemandRecordedForBlockedQueryMatch", func(t *testing.T) {
		_, _ = env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "external-psp ротация ключей",
			"top_k":     5,
			"use_graph": false,
		})
		deadline := time.Now().Add(3 * time.Second)
		found := false
		for time.Now().Before(deadline) {
			resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/denied-demand?hours=24", credsJWT(env.uSec.JWT), nil)
			if resp.StatusCode == http.StatusOK && strings.Contains(string(resp.Body), env.secretDocID) {
				found = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !found {
			t.Fatalf("expected async denied-demand record for secretDocID %s within 3s", env.secretDocID)
		}
	})

	t.Run("T1-F21-05_TrafficLightReportShowsGreenAndAlerts", func(t *testing.T) {
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/report?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
		m := mustJSONMap(t, resp.Body)
		if !hasAnyKey(m, "green_count", "orange_count", "red_count") {
			t.Fatalf("unexpected /v1/security/report schema: %v", m)
		}
	})
}

func runTier1F22DeniedDemandBruteforce(t *testing.T, env *e2eEnv) {
	uProbe := env.createUser(t, "bf1", "E2E Bruteforce Probe 1", []string{"reader"}, true)
	aclDeny := env.createACL(t, "user", uProbe.ID, "document", env.secretDocID, []string{"read", "search"}, "deny")
	t.Cleanup(func() {
		_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclDeny, credsJWT(env.uAdmin.JWT), nil)
	})

	t.Run("T1-F22-01_SecurityOfficerGetsDeniedDemand200", func(t *testing.T) {
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/denied-demand?hours=24", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
	})

	t.Run("T1-F22-02_ReaderDirectGetDenied403IncrementsDeniedDemand", func(t *testing.T) {
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.secretDocID, credsJWT(uProbe.JWT), nil)
		mustStatus(t, resp, http.StatusForbidden)
	})

	t.Run("T1-F22-03_ThreeDeniedCallsCreateRedBruteforceAlert", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.secretDocID, credsJWT(uProbe.JWT), nil)
			mustStatus(t, resp, http.StatusForbidden)
		}
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=red", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
		found := false
		for _, al := range sliceMapVal(mustJSONMap(t, resp.Body), "items") {
			if strVal(al, "category") == "bruteforce_denied" && strVal(al, "user_id") == uProbe.ID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected red bruteforce_denied alert for user %s", uProbe.ID)
		}
	})

	t.Run("T1-F22-04_FilterAlertsBySeverityAndStatus", func(t *testing.T) {
		resp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=red&status=open", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, resp, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, resp.Body), "items")) == 0 {
			t.Fatalf("expected open red alerts")
		}
	})

	t.Run("T1-F22-05_SecurityOfficerResolvesAlert", func(t *testing.T) {
		listResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=red&status=open", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, listResp, http.StatusOK)
		var targetAlertID string
		for _, al := range sliceMapVal(mustJSONMap(t, listResp.Body), "items") {
			if strVal(al, "category") == "bruteforce_denied" && strVal(al, "user_id") == uProbe.ID {
				targetAlertID = strVal(al, "id")
				break
			}
		}
		if targetAlertID == "" {
			t.Fatalf("missing bruteforce alert to resolve")
		}
		patchResp, _ := env.client.doJSON(context.Background(), http.MethodPatch, "/v1/security/alerts/"+targetAlertID, credsJWT(env.uSec.JWT), map[string]string{
			"status": "resolved",
		})
		mustStatus(t, patchResp, http.StatusOK)
	})
}

func runTier1F23Stage4Exclusions(t *testing.T, env *e2eEnv) {
	assertStage4Excluded := func(t *testing.T, method, path string, creds authCreds) {
		t.Helper()
		resp, err := env.client.doJSON(context.Background(), method, path, creds, map[string]any{"query": "test"})
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("Stage 4 route %s %s must be excluded (404/405), got %d: %s",
				method, path, resp.StatusCode, truncateStr(string(resp.Body), 200))
		}
	}

	t.Run("T1-F23-01_CopilotSecuritySummaryExcluded", func(t *testing.T) {
		assertStage4Excluded(t, http.MethodPost, "/v1/copilot/security-summary", credsJWT(env.uSec.JWT))
	})

	t.Run("T1-F23-02_CopilotGenerateRegexExcluded", func(t *testing.T) {
		assertStage4Excluded(t, http.MethodPost, "/v1/copilot/generate-regex", credsJWT(env.uSec.JWT))
	})

	t.Run("T1-F23-03_CopilotKnowledgeGapsExcluded", func(t *testing.T) {
		assertStage4Excluded(t, http.MethodPost, "/v1/copilot/knowledge-gaps", credsJWT(env.uOwner.JWT))
	})

	t.Run("T1-F23-04_PlaygroundSimulateExcluded", func(t *testing.T) {
		assertStage4Excluded(t, http.MethodPost, "/v1/playground/simulate", credsJWT(env.uAdmin.JWT))
	})

	t.Run("T1-F23-05_OpenAPIContainsZeroCopilotOrPlaygroundPaths", func(t *testing.T) {
		resp, _ := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		mustStatus(t, resp, http.StatusOK)
		spec := string(resp.Body)
		if strings.Contains(spec, "/v1/copilot") || strings.Contains(spec, "/v1/playground") {
			t.Fatalf("/openapi.yaml contains Stage 4 paths")
		}
	})
}

func containsStr(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}
