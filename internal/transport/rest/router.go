package rest

import (
	"net/http"
)

// RouterDeps aggregates Stage 2 and Stage 3 HTTP handlers and auth middleware.
type RouterDeps struct {
	Auth       *Authenticator
	AuthH      *AuthHandlers
	AgentH     *AgentHandlers
	ACLH       *ACLHandlers
	DLPH       *DLPHandlers
	SecH       *SecurityHandlers
	RetrievalH *RetrievalHandlers
	SourceH    *SourceHandlers
	DocH       *DocumentHandlers
	MonH       *MonitoringHandlers
	DocsH      *DocsHandlers
}

// RegisterRoutes mounts REST endpoints onto mux with JWT/API-Key auth and role enforcement.
func RegisterRoutes(mux *http.ServeMux, d RouterDeps) {
	registerStage2Routes(mux, d)
	registerStage3Routes(mux, d)

	if d.DocsH != nil {
		mux.HandleFunc("/openapi.yaml", methodGetOnly(d.DocsH.ServeOpenAPI))
		mux.HandleFunc("/docs", methodGetOnly(d.DocsH.ServeSwaggerUI))
	}

	// Ensure unregistered /v1/* paths (including excluded Stage 4 routes) never fall through to SPA HTML.
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
	})
}

func registerStage2Routes(mux *http.ServeMux, d RouterDeps) {
	if d.AuthH != nil {
		mux.HandleFunc("POST /v1/auth/login", d.AuthH.Login)
		mux.Handle("POST /v1/auth/logout", d.Auth.RequireAuth(http.HandlerFunc(d.AuthH.Logout)))
		mux.Handle("GET /v1/auth/me", d.Auth.RequireAuth(http.HandlerFunc(d.AuthH.Me)))

		adminOnly := RequireRoles("platform_admin")
		mux.Handle("GET /v1/admin/users", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.ListUsers))))
		mux.Handle("POST /v1/admin/users", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.CreateUser))))
		mux.Handle("PATCH /v1/admin/users/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.PatchUser))))
		mux.Handle("PUT /v1/admin/users/{id}/roles", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.SetUserRoles))))
		mux.Handle("GET /v1/admin/roles", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.ListRoles))))
		mux.Handle("POST /v1/admin/roles", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AuthH.CreateRole))))
	}

	if d.AgentH != nil {
		adminOnly := RequireRoles("platform_admin")
		mux.Handle("GET /v1/admin/agents", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AgentH.ListAgents))))
		mux.Handle("POST /v1/admin/agents", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AgentH.CreateAgent))))
		mux.Handle("PATCH /v1/admin/agents/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AgentH.PatchAgent))))
		mux.Handle("DELETE /v1/admin/agents/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AgentH.DeleteAgent))))
		mux.Handle("POST /v1/admin/agents/{id}/rotate-key", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.AgentH.RotateKey))))
	}

	if d.ACLH != nil {
		aclView := RequireRoles("platform_admin", "security_officer", "knowledge_owner")
		mux.Handle("GET /v1/acl/matrix", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.Matrix))))
		mux.Handle("GET /v1/acl/rules", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.ListRules))))
		mux.Handle("POST /v1/acl/rules", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.CreateRule))))
		mux.Handle("PATCH /v1/acl/rules/{id}", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.PatchRule))))
		mux.Handle("DELETE /v1/acl/rules/{id}", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.DeleteRule))))
		mux.Handle("POST /v1/acl/check", d.Auth.RequireAuth(aclView(http.HandlerFunc(d.ACLH.CheckAccess))))
	}

	if d.DLPH != nil {
		dlpView := RequireRoles("security_officer", "platform_admin", "knowledge_owner")
		dlpEdit := RequireRoles("security_officer", "knowledge_owner")
		mux.Handle("GET /v1/dlp/rules", d.Auth.RequireAuth(dlpView(http.HandlerFunc(d.DLPH.ListRules))))
		mux.Handle("POST /v1/dlp/rules", d.Auth.RequireAuth(dlpEdit(http.HandlerFunc(d.DLPH.CreateRule))))
		mux.Handle("PATCH /v1/dlp/rules/{id}", d.Auth.RequireAuth(dlpEdit(http.HandlerFunc(d.DLPH.PatchRule))))
		mux.Handle("DELETE /v1/dlp/rules/{id}", d.Auth.RequireAuth(dlpEdit(http.HandlerFunc(d.DLPH.DeleteRule))))
		mux.Handle("GET /v1/dlp/stats", d.Auth.RequireAuth(dlpView(http.HandlerFunc(d.DLPH.Stats))))
		mux.Handle("POST /v1/dlp/test", d.Auth.RequireAuth(dlpView(http.HandlerFunc(d.DLPH.Test))))
	}

	if d.SecH != nil {
		secReport := RequireRoles("security_officer", "platform_admin")
		secOnly := RequireRoles("security_officer")
		flagReqView := RequireRoles("security_officer", "knowledge_owner")
		flagManage := RequireRoles("platform_admin", "knowledge_owner")

		mux.Handle("GET /v1/security/report", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.SecH.Report))))
		mux.Handle("GET /v1/security/alerts", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.SecH.ListAlerts))))
		mux.Handle("PATCH /v1/security/alerts/{id}", d.Auth.RequireAuth(secOnly(http.HandlerFunc(d.SecH.PatchAlert))))
		mux.Handle("GET /v1/security/flag-requests", d.Auth.RequireAuth(flagReqView(http.HandlerFunc(d.SecH.ListFlagRequests))))
		mux.Handle("POST /v1/security/flag-requests", d.Auth.RequireAuth(secOnly(http.HandlerFunc(d.SecH.CreateFlagRequest))))
		mux.Handle("PATCH /v1/security/flag-requests/{id}", d.Auth.RequireAuth(RequireRoles("knowledge_owner")(http.HandlerFunc(d.SecH.PatchFlagRequest))))
		mux.Handle("GET /v1/security/denied-demand", d.Auth.RequireAuth(secOnly(http.HandlerFunc(d.SecH.DeniedDemand))))
		mux.Handle("PATCH /v1/documents/{id}/flags", d.Auth.RequireAuth(flagManage(http.HandlerFunc(d.SecH.PatchDocumentFlags))))
	}
}

func registerStage3Routes(mux *http.ServeMux, d RouterDeps) {
	if d.RetrievalH != nil {
		mux.Handle("POST /v1/retrieve", d.Auth.RequireAuth(http.HandlerFunc(d.RetrievalH.Retrieve)))
		mux.Handle("POST /v1/answer", d.Auth.RequireAuth(http.HandlerFunc(d.RetrievalH.Answer)))
		mux.Handle("POST /v1/graph/explore", d.Auth.RequireAuth(http.HandlerFunc(d.RetrievalH.ExploreGraph)))
		mux.Handle("POST /v1/feedback", d.Auth.RequireAuth(http.HandlerFunc(d.RetrievalH.Feedback)))
	}

	if d.SourceH != nil {
		mux.Handle("GET /v1/sources", d.Auth.RequireAuth(http.HandlerFunc(d.SourceH.ListAllowedSources)))
		adminOnly := RequireRoles("platform_admin")
		mux.Handle("GET /v1/admin/sources", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminListSources))))
		mux.Handle("POST /v1/admin/sources", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminCreateSource))))
		mux.Handle("GET /v1/admin/sources/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminGetSource))))
		mux.Handle("PATCH /v1/admin/sources/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminPatchSource))))
		mux.Handle("DELETE /v1/admin/sources/{id}", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminDeleteSource))))
		mux.Handle("POST /v1/admin/sources/browse", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminBrowseSource))))
		mux.Handle("POST /v1/admin/sources/test", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminTestSourceConfig))))
		mux.Handle("POST /v1/admin/sources/{id}/test", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminTestSourceByID))))
		mux.Handle("POST /v1/admin/sources/{id}/sync", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminSyncSource))))
		mux.Handle("POST /v1/admin/demo-seed", d.Auth.RequireAuth(adminOnly(http.HandlerFunc(d.SourceH.AdminDemoSeed))))
	}

	if d.DocH != nil {
		catalogEdit := RequireRoles("platform_admin", "knowledge_owner")
		trashView := RequireRoles("platform_admin", "knowledge_owner", "security_officer")
		mux.Handle("GET /v1/documents", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.ListDocuments)))
		mux.Handle("GET /v1/documents/trash", d.Auth.RequireAuth(trashView(http.HandlerFunc(d.DocH.ListTrash))))
		mux.Handle("GET /v1/documents/{id}", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.GetDocument)))
		mux.Handle("GET /v1/documents/{id}/versions", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.ListVersions)))
		mux.Handle("GET /v1/documents/{id}/chunks", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.GetChunks)))
		mux.Handle("GET /v1/documents/{id}/graph", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.GetDocumentGraph)))
		mux.Handle("GET /v1/entities", d.Auth.RequireAuth(http.HandlerFunc(d.DocH.ListEntities)))
		mux.Handle("POST /v1/documents/upload", d.Auth.RequireAuth(catalogEdit(http.HandlerFunc(d.DocH.UploadDocument))))
		mux.Handle("DELETE /v1/documents/{id}", d.Auth.RequireAuth(catalogEdit(http.HandlerFunc(d.DocH.DeleteDocument))))
		mux.Handle("POST /v1/documents/{id}/restore", d.Auth.RequireAuth(catalogEdit(http.HandlerFunc(d.DocH.RestoreDocument))))
	}

	if d.MonH != nil {
		secReport := RequireRoles("security_officer", "platform_admin")
		analyticsView := RequireRoles("platform_admin", "security_officer", "knowledge_owner")
		mux.Handle("GET /v1/monitoring/dashboard", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.MonH.Dashboard))))
		mux.Handle("GET /v1/monitoring/audit", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.MonH.ListAudit))))
		mux.Handle("GET /v1/monitoring/audit/{id}", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.MonH.GetAuditDetail))))
		mux.Handle("GET /v1/monitoring/documents/stats", d.Auth.RequireAuth(analyticsView(http.HandlerFunc(d.MonH.DocumentStats))))
		mux.Handle("GET /v1/monitoring/topics", d.Auth.RequireAuth(analyticsView(http.HandlerFunc(d.MonH.Topics))))
		mux.Handle("GET /v1/monitoring/dead-knowledge", d.Auth.RequireAuth(analyticsView(http.HandlerFunc(d.MonH.DeadKnowledge))))
		mux.Handle("GET /v1/monitoring/knowledge-gaps", d.Auth.RequireAuth(analyticsView(http.HandlerFunc(d.MonH.KnowledgeGaps))))
		mux.Handle("GET /v1/monitoring/stream", d.Auth.RequireAuth(secReport(http.HandlerFunc(d.MonH.Stream))))
	}
}

func methodGetOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		next(w, r)
	}
}
