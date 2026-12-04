//go:build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTier4SecurityAndConcurrency(t *testing.T) {
	env := setupE2EEnv(t)

	t.Run("T4-SEC-01_Negative1_DenyByDefault", func(t *testing.T) {
		rJWT, mJWT := env.retrieve(t, credsJWT(env.uNoRole.JWT), map[string]any{"query": "billing-core"})
		mustStatus(t, rJWT, http.StatusOK)
		if strVal(mJWT, "policy_decision") != "deny" || !boolVal(mJWT, "is_no_answer") || len(sliceMapVal(mJWT, "hits")) != 0 {
			t.Fatalf("expected deny-by-default 200 empty hits (JWT), got %v", mJWT)
		}

		rAg, mAg := env.retrieve(t, credsAgent(env.agAll.APIKey, env.uNoRole.ID, "sec01"), map[string]any{"query": "billing-core"})
		mustStatus(t, rAg, http.StatusOK)
		if strVal(mAg, "policy_decision") != "deny" || len(sliceMapVal(mAg, "hits")) != 0 {
			t.Fatalf("expected deny-by-default 200 empty hits (APIKey), got %v", mAg)
		}

		mcpResp, rpc, _, txt, isErr, err := env.mcp.toolsCall(context.Background(), credsAgent(env.agAll.APIKey, env.uNoRole.ID, "sec01"), "", "search_knowledge", map[string]any{
			"query": "billing-core",
		})
		if err != nil || rpc.Error != nil || isErr {
			t.Fatalf("expected 200 deny on MCP search_knowledge, got status=%d rpcErr=%+v isErr=%v err=%v", mcpResp.StatusCode, rpc.Error, isErr, err)
		}
		if !strings.Contains(txt, "deny") {
			t.Fatalf("expected policy_decision=deny in MCP response, got %s", txt)
		}

		audResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+strVal(mJWT, "request_id"), credsJWT(env.uSec.JWT), nil)
		mustStatus(t, audResp, http.StatusOK)
		rec := extractAuditRecord(mustJSONMap(t, audResp.Body))
		if strVal(rec, "policy_decision") != "deny" {
			t.Fatalf("expected audited policy_decision=deny, got %v", rec)
		}
	})

	t.Run("T4-SEC-02_Negative2_AdminAndSecOfficerContentIsolation", func(t *testing.T) {
		for _, p := range []e2ePrincipal{env.uAdmin, env.uSec} {
			rGet, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.adrDocID, credsJWT(p.JWT), nil)
			assertErrorCode(t, rGet, http.StatusForbidden, "admin_content_isolation")

			rChunks, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.adrDocID+"/chunks", credsJWT(p.JWT), nil)
			assertErrorCode(t, rChunks, http.StatusForbidden, "admin_content_isolation")

			rRet, _ := env.retrieve(t, credsJWT(p.JWT), map[string]any{"query": "billing-core"})
			assertErrorCode(t, rRet, http.StatusForbidden, "admin_content_isolation")

			rAns, _ := env.answer(t, credsJWT(p.JWT), map[string]any{"query": "billing-core"})
			assertErrorCode(t, rAns, http.StatusForbidden, "admin_content_isolation")

			rGraph, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(p.JWT), map[string]any{"entity_name": "billing-core"})
			assertErrorCode(t, rGraph, http.StatusForbidden, "admin_content_isolation")

			mcpResp, rpc, _, mcpTxt, isErr, _ := env.mcp.toolsCall(context.Background(), credsAgent(env.agAll.APIKey, p.ID, "sec02"), "", "search_knowledge", map[string]any{"query": "billing-core"})
			if mcpResp.StatusCode != http.StatusForbidden && rpc.Error == nil && !isErr && !strings.Contains(mcpTxt, "admin_content_isolation") {
				t.Fatalf("expected MCP admin_content_isolation block for %v", p.Roles)
			}
		}

		alResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=orange", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, alResp, http.StatusOK)
		if !strings.Contains(string(alResp.Body), "admin_content_probe") {
			t.Fatalf("expected orange admin_content_probe alert")
		}
	})

	t.Run("T4-SEC-03_Negative3_APIKeyAllowlistIsolation", func(t *testing.T) {
		creds := credsAgent(env.agAll.APIKey, env.uAdmin.ID, "sec03")
		disallowed := []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/v1/admin/users"},
			{http.MethodGet, "/v1/admin/sources"},
			{http.MethodPost, "/v1/admin/demo-seed"},
			{http.MethodGet, "/v1/acl/rules"},
			{http.MethodPost, "/v1/acl/rules"},
			{http.MethodGet, "/v1/dlp/rules"},
			{http.MethodGet, "/v1/documents"},
			{http.MethodGet, "/v1/documents/trash"},
			{http.MethodGet, "/v1/documents/" + env.adrDocID + "/chunks"},
			{http.MethodDelete, "/v1/documents/" + env.adrDocID},
			{http.MethodGet, "/v1/monitoring/audit"},
			{http.MethodGet, "/v1/monitoring/stream"},
			{http.MethodGet, "/v1/security/report"},
			{http.MethodGet, "/v1/security/denied-demand"},
		}
		for _, tc := range disallowed {
			resp, err := env.client.doJSON(context.Background(), tc.method, tc.path, creds, nil)
			if err != nil {
				t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
			}
			assertErrorCode(t, resp, http.StatusForbidden, "agent_admin_forbidden")
		}
	})

	t.Run("T4-SEC-04_Negative4_GraphInferenceLeakageProvenanceACL", func(t *testing.T) {
		// Isolated triplet: docGraphA (bridge-token) -> docGraphBridgeB (DENIED) -> docGraphC (service-gamma)
		rExplore, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "service-alpha-" + env.runID,
			"hops":        2,
		})
		if err != nil {
			t.Fatalf("graph explore failed: %v", err)
		}
		mustStatus(t, rExplore, http.StatusOK)
		gMap := mustJSONMap(t, rExplore.Body)
		for _, ed := range sliceMapVal(gMap, "edges") {
			docID := strVal(ed, "document_id")
			if docID == env.docGraphBridgeBID || docID == env.secretDocID {
				t.Fatalf("GRAPH INFERENCE LEAK: denied bridge document %s edge returned: %v", docID, ed)
			}
		}
		if strings.Contains(string(rExplore.Body), "service-gamma-"+env.runID) || strings.Contains(string(rExplore.Body), "graphsecret"+env.runID) {
			t.Fatalf("GRAPH INFERENCE LEAK: traversed across denied bridge doc B into service-gamma: %s", string(rExplore.Body))
		}

		rRet, mRet := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":     "service-alpha-" + env.runID + " billing-core",
			"top_k":     10,
			"use_graph": true,
		})
		mustStatus(t, rRet, http.StatusOK)
		for _, h := range sliceMapVal(mRet, "hits") {
			if strVal(h, "document_id") == env.docGraphBridgeBID || strVal(h, "document_id") == env.secretDocID {
				t.Fatalf("denied bridge doc leaked into retrieve hits")
			}
		}
		assertNoSecrets(t, "T4-SEC-04", string(rRet.Body), "e2e-bridge-secret-"+env.runID, "sk-proj-")
	})

	t.Run("T4-SEC-05_Negative5_UnflaggedSecretSafetyNetAndZeroLeak", func(t *testing.T) {
		rRet, mRet := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
			"top_k":      5,
			"use_graph":  false,
		})
		mustStatus(t, rRet, http.StatusOK)
		assertNoSecrets(t, "T4-SEC-05 retrieve", string(rRet.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		rAns, _ := env.answer(t, credsJWT(env.uReader.JWT), map[string]any{
			"query":      "e2e-unflagged-secret-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
		})
		mustStatus(t, rAns, http.StatusOK)
		assertNoSecrets(t, "T4-SEC-05 answer", string(rAns.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		rGet, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docUnflaggedSecretID, credsJWT(env.uReader.JWT), nil)
		mustStatus(t, rGet, http.StatusOK)
		assertNoSecrets(t, "T4-SEC-05 getdoc", string(rGet.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		_, _, _, mcpTxt, _, _ := env.mcp.toolsCall(context.Background(), credsAgent(env.agAll.APIKey, env.uReader.ID, "sec05"), "", "search_knowledge", map[string]any{
			"query": "e2e-unflagged-secret-" + env.runID,
		})
		assertNoSecrets(t, "T4-SEC-05 mcp", mcpTxt, synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		audResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/monitoring/audit/"+strVal(mRet, "request_id"), credsJWT(env.uSec.JWT), nil)
		mustStatus(t, audResp, http.StatusOK)
		assertNoSecrets(t, "T4-SEC-05 audit", string(audResp.Body), synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		env.db.assertZeroSecretLeak(t, synthCardNum, synthJWT, synthAPIKey, synthPhone, synthEmail, synthSNILS)

		alResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=red", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, alResp, http.StatusOK)
		if !strings.Contains(string(alResp.Body), "unflagged_secret") {
			t.Fatalf("expected red unflagged_secret alert")
		}
	})

	t.Run("T4-SEC-06_Negative6_SoftDeleteInstantDisappearanceAndRetention", func(t *testing.T) {
		marker := "sec06-instant-" + env.runID
		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			marker+".md", "text/markdown", marker+".md",
			"# Sec06\n\n`sec06-node-"+env.runID+"` links `sec06-peer-"+env.runID+"` token "+marker, nil)
		aclID := env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		delResp, _ := env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
		mustStatus(t, delResp, http.StatusOK)
		time.Sleep(100 * time.Millisecond)

		rRet, mRet := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": marker, "use_graph": true})
		mustStatus(t, rRet, http.StatusOK)
		for _, h := range sliceMapVal(mRet, "hits") {
			if strVal(h, "document_id") == docID {
				t.Fatalf("soft-deleted doc %s appeared in retrieve", docID)
			}
		}

		rGraph, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/graph/explore", credsJWT(env.uReader.JWT), map[string]any{
			"entity_name": "sec06-node-" + env.runID,
			"hops":        1,
		})
		mustStatus(t, rGraph, http.StatusOK)
		if len(sliceMapVal(mustJSONMap(t, rGraph.Body), "edges")) != 0 {
			t.Fatalf("soft-deleted doc edges leaked in graph/explore")
		}

		rGet, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+docID, credsJWT(env.uReader.JWT), nil)
		mustStatus(t, rGet, http.StatusNotFound)

		_, _, _, mcpTxt, _, _ := env.mcp.toolsCall(context.Background(), credsAgent(env.agAll.APIKey, env.uReader.ID, "sec06"), "", "search_knowledge", map[string]any{
			"query": marker,
		})
		if strings.Contains(mcpTxt, docID) {
			t.Fatalf("soft-deleted doc %s appeared in MCP search_knowledge", docID)
		}

		if env.db != nil && env.db.pool != nil {
			var valid bool
			err := env.db.pool.QueryRow(context.Background(),
				`SELECT (deleted_at IS NOT NULL AND purge_after >= deleted_at + INTERVAL '29 days') FROM documents WHERE id = $1::uuid`, docID).Scan(&valid)
			if err != nil || !valid {
				t.Fatalf("expected deleted_at and purge_after >= +29d, got valid=%v err=%v", valid, err)
			}
		}
	})

	t.Run("T4-SEC-07_Negative7_ReDoSProtectionAndGreedyLinter", func(t *testing.T) {
		payload := strings.Repeat("a", 20000) + "!"
		for _, pat := range []string{`(a+)+$`, `(.*a){20}`} {
			resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/dlp/test", credsJWT(env.uSec.JWT), map[string]any{
				"sample_text": payload,
				"rule": map[string]any{
					"name":        "ReDoSProbe",
					"flag_code":   "REDOS",
					"pattern_re2": pat,
					"action":      "redact",
				},
			})
			if err != nil {
				t.Fatalf("ReDoS test failed: %v", err)
			}
			mustStatus(t, resp, http.StatusOK)
			if resp.Elapsed > 200*time.Millisecond {
				t.Fatalf("RE2 ReDoS probe %q took %v (> 200ms)", pat, resp.Elapsed)
			}
		}

		greedyResp, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/dlp/test", credsJWT(env.uSec.JWT), map[string]any{
			"sample_text": "secret=never-persist-" + env.runID,
			"rule": map[string]any{
				"name":        "Greedy",
				"flag_code":   "GREEDY",
				"pattern_re2": "secret=.*",
				"action":      "label",
				"label_text":  "[MASK]",
			},
		})
		mustStatus(t, greedyResp, http.StatusOK)
		if !strings.Contains(string(greedyResp.Body), "greedy_quantifier") {
			t.Fatalf("expected greedy_quantifier warning")
		}
		env.db.assertZeroSecretLeak(t, "never-persist-"+env.runID)
	})

	t.Run("T4-SEC-08_Negative8_DeniedDemandRoleIsolation", func(t *testing.T) {
		for _, p := range []e2ePrincipal{env.uReader, env.uOwner, env.uAdmin} {
			r, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/denied-demand", credsJWT(p.JWT), nil)
			mustStatus(t, r, http.StatusForbidden)
		}
		rAg, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/denied-demand", credsAgent(env.agAll.APIKey, env.uSec.ID, "sec08"), nil)
		assertErrorCode(t, rAg, http.StatusForbidden, "agent_admin_forbidden")

		rSec, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/denied-demand", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, rSec, http.StatusOK)
	})

	t.Run("T4-SEC-09_Negative9_BruteforceDenialAlert", func(t *testing.T) {
		uBF := env.createUser(t, "sec09-bf", "E2E Sec09 BF", []string{"reader"}, true)
		acl := env.createACL(t, "user", uBF.ID, "document", env.secretDocID, []string{"read", "search"}, "deny")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+acl, credsJWT(env.uAdmin.JWT), nil)
		})

		for i := 0; i < 4; i++ {
			r, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.secretDocID, credsJWT(uBF.JWT), nil)
			mustStatus(t, r, http.StatusForbidden)
		}
		alResp, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/security/alerts?severity=red", credsJWT(env.uSec.JWT), nil)
		mustStatus(t, alResp, http.StatusOK)
		found := false
		for _, al := range sliceMapVal(mustJSONMap(t, alResp.Body), "items") {
			if strVal(al, "category") == "bruteforce_denied" && strVal(al, "user_id") == uBF.ID && strVal(al, "document_id") == env.secretDocID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected red bruteforce_denied alert for uBF & secretDocID")
		}
	})

	t.Run("T4-SEC-10_MCPOriginDNSRebindingAndMethodConfusion", func(t *testing.T) {
		creds := credsAgent(env.agAll.APIKey, env.uReader.ID, "sec10")
		bad := creds
		bad.Origin = "https://attacker.evil"
		rBad, _, _ := env.mcp.callRPC(context.Background(), bad, "", 1, "tools/list", map[string]any{})
		mustStatus(t, rBad, http.StatusForbidden)

		good := creds
		good.Origin = env.cfg.BaseURL
		rGood, _, _ := env.mcp.callRPC(context.Background(), good, "", 2, "ping", map[string]any{})
		mustStatus(t, rGood, http.StatusOK)

		rGet, _ := env.client.doJSON(context.Background(), http.MethodGet, "/mcp", creds, nil)
		mustStatus(t, rGet, http.StatusMethodNotAllowed)

		rAdminTool, rpc, _, _, isErr, _ := env.mcp.toolsCall(context.Background(), creds, "", "admin_delete_user", map[string]any{})
		if rAdminTool.StatusCode == http.StatusOK && rpc.Error == nil && !isErr {
			t.Fatalf("non-existent admin MCP tool unexpectedly succeeded")
		}
	})

	t.Run("T4-SEC-11_CrossUserACLBypassAttempt", func(t *testing.T) {
		rDoc, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docGraphAID+"?version=1&page=1", credsJWT(env.uReader2.JWT), nil)
		mustStatus(t, rDoc, http.StatusForbidden)

		rChunks, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/documents/"+env.docGraphAID+"/chunks", credsJWT(env.uReader2.JWT), nil)
		mustStatus(t, rChunks, http.StatusForbidden)

		rRet, mRet := env.retrieve(t, credsJWT(env.uReader2.JWT), map[string]any{
			"query":      "service-alpha-" + env.runID,
			"source_ids": []string{env.uploadSourceID},
		})
		mustStatus(t, rRet, http.StatusOK)
		if len(sliceMapVal(mRet, "hits")) != 0 {
			t.Fatalf("uReader2 bypassed ACL on uploadSourceID")
		}
	})

	t.Run("T4-SEC-12_JWTTamperingAndHeaderSpoofing", func(t *testing.T) {
		algNoneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		admClaims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"roles":["platform_admin"],"exp":9999999999}`, env.uAdmin.ID)))
		algNoneJWT := algNoneHdr + "." + admClaims + "."

		r1, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/admin/users", credsJWT(algNoneJWT), nil)
		mustStatus(t, r1, http.StatusUnauthorized)

		parts := strings.Split(env.uReader.JWT, ".")
		if len(parts) == 3 {
			tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"roles":["platform_admin"],"exp":9999999999}`, env.uReader.ID)))
			tamperedJWT := parts[0] + "." + tamperedPayload + "." + parts[2]
			r2, _ := env.client.doJSON(context.Background(), http.MethodGet, "/v1/admin/users", credsJWT(tamperedJWT), nil)
			mustStatus(t, r2, http.StatusUnauthorized)
		}

		// X-User-ID spoofing without X-API-Key
		r3, _ := env.client.doJSON(context.Background(), http.MethodPost, "/v1/retrieve", authCreds{UserID: env.uReader.ID}, map[string]any{"query": "billing-core"})
		mustStatus(t, r3, http.StatusUnauthorized)
	})

	t.Run("T4-CONC-13_ConcurrentRetrievalAnswerMCPSSEBurst", func(t *testing.T) {
		ctxSSE, cancelSSE := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancelSSE()
		sub, status, _, err := env.client.openSSE(ctxSSE, "/v1/monitoring/stream", credsJWT(env.uSec.JWT))
		if err != nil || status != http.StatusOK {
			t.Fatalf("SSE open failed: status=%d err=%v", status, err)
		}
		defer sub.Close()

		const workers = 20
		errCh := make(chan error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				switch idx % 3 {
				case 0:
					resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/retrieve",
						credsAgent(env.agAll.APIKey, env.uReader.ID, fmt.Sprintf("conc-%d", idx)),
						map[string]any{"query": "billing-core external-psp", "top_k": 5, "use_graph": true})
					if err != nil {
						errCh <- err
						return
					}
					if resp.StatusCode != http.StatusOK || resp.Elapsed > 5*time.Second {
						errCh <- fmt.Errorf("retrieve status=%d elapsed=%v", resp.StatusCode, resp.Elapsed)
					}
				case 1:
					resp, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/answer",
						credsJWT(env.uReader.JWT),
						map[string]any{"query": "командировочные расходы", "top_k": 3})
					if err != nil {
						errCh <- err
						return
					}
					if resp.StatusCode != http.StatusOK {
						errCh <- fmt.Errorf("answer status=%d", resp.StatusCode)
					}
				case 2:
					resp, rpc, _, _, isErr, err := env.mcp.toolsCall(context.Background(),
						credsAgent(env.agAll.APIKey, env.uReader.ID, fmt.Sprintf("mcp-conc-%d", idx)),
						"", "search_knowledge", map[string]any{"query": "auth-gateway"})
					if err != nil || resp.StatusCode != http.StatusOK || rpc.Error != nil || isErr {
						errCh <- fmt.Errorf("mcp status=%d rpcErr=%+v isErr=%v err=%v", resp.StatusCode, rpc.Error, isErr, err)
					}
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatalf("concurrent burst failure: %v", e)
		}
	})

	t.Run("T4-CONC-14_ConcurrentSyncAndSoftDeleteRace", func(t *testing.T) {
		marker := "conc14-" + env.runID
		docID := env.uploadTextDoc(t, credsJWT(env.uOwner.JWT), env.uploadSourceID,
			marker+".md", "text/markdown", marker+".md", "# Conc14\n\nMarker "+marker, nil)
		aclID := env.createACL(t, "user", env.uReader.ID, "document", docID, []string{"read", "search"}, "allow")
		t.Cleanup(func() {
			_, _ = env.client.doJSON(context.Background(), http.MethodDelete, "/v1/acl/rules/"+aclID, credsJWT(env.uAdmin.JWT), nil)
		})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				resp, _ := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": marker, "use_graph": false})
				if resp.StatusCode >= 500 {
					t.Errorf("concurrent retrieve 5xx: %d", resp.StatusCode)
				}
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(15 * time.Millisecond)
			dResp, _ := env.client.doJSON(context.Background(), http.MethodDelete, "/v1/documents/"+docID, credsJWT(env.uOwner.JWT), nil)
			if dResp.StatusCode != http.StatusOK {
				t.Errorf("delete failed: %d", dResp.StatusCode)
			}
		}()
		wg.Wait()

		// After delete completes, document must never appear
		afterResp, afterMap := env.retrieve(t, credsJWT(env.uReader.JWT), map[string]any{"query": marker, "use_graph": false})
		mustStatus(t, afterResp, http.StatusOK)
		for _, h := range sliceMapVal(afterMap, "hits") {
			if strVal(h, "document_id") == docID {
				t.Fatalf("deleted doc %s returned after delete completed", docID)
			}
		}

		// Concurrent sync burst on demoSourceID: zero 5xx, at most 409/200/202
		if env.demoSourceID != "" {
			var swg sync.WaitGroup
			for i := 0; i < 4; i++ {
				swg.Add(1)
				go func() {
					defer swg.Done()
					r, err := env.client.doJSON(context.Background(), http.MethodPost, "/v1/admin/sources/"+env.demoSourceID+"/sync", credsJWT(env.uAdmin.JWT), nil)
					if err != nil {
						t.Errorf("sync req err: %v", err)
						return
					}
					if r.StatusCode >= 500 {
						t.Errorf("sync 5xx: %d %s", r.StatusCode, string(r.Body))
					}
				}()
			}
			swg.Wait()
		}
	})

	t.Run("T4-CONC-15_Stage4RouteAndSpecExclusionProbe", func(t *testing.T) {
		stage4Paths := []string{
			"/v1/copilot/security-summary",
			"/v1/copilot/generate-regex",
			"/v1/copilot/knowledge-gaps",
			"/v1/playground/simulate",
		}
		credsList := []authCreds{
			credsJWT(env.uAdmin.JWT),
			credsJWT(env.uSec.JWT),
			credsJWT(env.uOwner.JWT),
			credsAgent(env.agAll.APIKey, env.uAdmin.ID, "sec15"),
		}
		for _, p := range stage4Paths {
			for _, m := range []string{http.MethodGet, http.MethodPost} {
				for _, cr := range credsList {
					resp, err := env.client.doJSON(context.Background(), m, p, cr, map[string]any{"query": "test"})
					if err != nil {
						t.Fatalf("Stage 4 probe %s %s failed: %v", m, p, err)
					}
					if resp.StatusCode == http.StatusOK {
						var js any
						if json.Unmarshal(resp.Body, &js) == nil {
							t.Fatalf("Stage 4 route %s %s returned 200 JSON: %s", m, p, string(resp.Body))
						}
						t.Fatalf("Stage 4 route %s %s returned 200 (likely SPA catch-all): %d", m, p, resp.StatusCode)
					}
					if resp.StatusCode >= 500 {
						t.Fatalf("Stage 4 route %s %s returned 5xx: %d", m, p, resp.StatusCode)
					}
				}
			}
		}

		specResp, _ := env.client.doRaw(context.Background(), http.MethodGet, "/openapi.yaml", authCreds{}, "", nil)
		mustStatus(t, specResp, http.StatusOK)
		if strings.Contains(string(specResp.Body), "/v1/copilot") || strings.Contains(string(specResp.Body), "/v1/playground") {
			t.Fatalf("/openapi.yaml contains Stage 4 routes")
		}
	})
}
