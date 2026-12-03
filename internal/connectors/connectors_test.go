package connectors

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"rag-hub/internal/domain/entity"
)

func TestGitHubConnectorMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user":
			_, _ = w.Write([]byte(`{"login":"raghub-bot"}`))
		case "/user/repos":
			_, _ = w.Write([]byte(`[{"full_name":"org/docs","name":"docs","default_branch":"main"}]`))
		case "/repos/org/docs/branches":
			_, _ = w.Write([]byte(`[{"name":"main"},{"name":"dev"}]`))
		case "/repos/org/docs/git/trees/main":
			_, _ = w.Write([]byte(`{"sha":"tree-1","truncated":false,"tree":[
				{"path":"README.md","type":"blob","sha":"sha-1","size":20},
				{"path":"image.png","type":"blob","sha":"sha-2","size":50}
			]}`))
		case "/repos/org/docs/contents/README.md":
			_, _ = w.Write([]byte("# Hello GitHub"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gh, err := NewGitHubConnector(srv.URL)
	if err != nil {
		t.Fatalf("NewGitHubConnector failed: %v", err)
	}
	cfg := entity.SourceConfig{Token: "ghp_test", Owner: "org", Repo: "docs", Branch: "main"}

	info, err := gh.TestConnection(t.Context(), entity.SourceConfig{Token: "ghp_test"})
	if err != nil || info.ConnectedAs != "raghub-bot" {
		t.Fatalf("TestConnection unexpected: info=%+v err=%v", info, err)
	}
	repos, err := gh.Browse(t.Context(), cfg, entity.BrowseRequest{Kind: "repo"})
	if err != nil || len(repos) != 1 || repos[0].ID != "org/docs" {
		t.Fatalf("Browse repos failed: %+v err=%v", repos, err)
	}
	branches, err := gh.Browse(t.Context(), cfg, entity.BrowseRequest{Kind: "branch"})
	if err != nil || len(branches) != 2 {
		t.Fatalf("Browse branches failed: %+v err=%v", branches, err)
	}

	inv, err := gh.ListFiles(t.Context(), cfg, "")
	if err != nil || len(inv.Files) != 1 || inv.Files[0].ExternalID != "README.md" {
		t.Fatalf("ListFiles failed: %+v err=%v", inv, err)
	}
	rc, err := gh.OpenFile(t.Context(), cfg, inv.Files[0])
	if err != nil {
		t.Fatalf("OpenFile failed: %v", err)
	}
	body, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(body) != "# Hello GitHub" {
		t.Fatalf("unexpected file content: %q", string(body))
	}
}

func TestYandexDiskConnectorMock(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`{"user":{"login":"yd-user","display_name":"YD User"}}`))
		case "/resources":
			p := r.URL.Query().Get("path")
			if p == "disk:/docs" {
				_, _ = w.Write([]byte(`{"_embedded":{"items":[
					{"resource_id":"id-1","name":"guide.docx","path":"disk:/docs/guide.docx","type":"file","sha256":"h1","size":120},
					{"resource_id":"id-dir","name":"sub","path":"disk:/docs/sub","type":"dir"}
				]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"_embedded":{"items":[{"resource_id":"id-2","name":"sub.md","path":"disk:/docs/sub/sub.md","type":"file","md5":"h2","size":40}]}}`))
		case "/resources/download":
			_, _ = w.Write([]byte(`{"href":"` + srvURL + `/blob"}`))
		case "/blob":
			_, _ = w.Write([]byte("yandex-content"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	yd, err := NewYandexDiskConnector(srv.URL)
	if err != nil {
		t.Fatalf("NewYandexDiskConnector failed: %v", err)
	}
	cfg := entity.SourceConfig{Token: "yd-oauth", Folders: []string{"disk:/docs"}}

	info, err := yd.TestConnection(t.Context(), cfg)
	if err != nil || info.ConnectedAs != "YD User" {
		t.Fatalf("TestConnection failed: %+v err=%v", info, err)
	}
	folders, err := yd.Browse(t.Context(), cfg, entity.BrowseRequest{Path: "disk:/docs"})
	if err != nil || len(folders) != 1 || folders[0].Name != "sub" {
		t.Fatalf("Browse failed: %+v err=%v", folders, err)
	}
	inv, err := yd.ListFiles(t.Context(), cfg, "")
	if err != nil || len(inv.Files) != 2 {
		t.Fatalf("ListFiles failed: %+v err=%v", inv, err)
	}
	rc, err := yd.OpenFile(t.Context(), cfg, inv.Files[0])
	if err != nil {
		t.Fatalf("OpenFile failed: %v", err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(data) != "yandex-content" {
		t.Fatalf("unexpected download: %q", string(data))
	}
}

func TestDemoSeedAndRegistry(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "doc.md"), []byte("# Demo"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "skip.exe"), []byte("bin"), 0o600)

	demo := NewDemoSeedConnector(dir)
	if _, err := demo.TestConnection(t.Context(), entity.SourceConfig{}); err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	inv, err := demo.ListFiles(t.Context(), entity.SourceConfig{}, "")
	if err != nil || len(inv.Files) != 1 || inv.Files[0].ExternalID != "doc.md" {
		t.Fatalf("ListFiles unexpected: %+v err=%v", inv, err)
	}
	rc, err := demo.OpenFile(t.Context(), entity.SourceConfig{}, inv.Files[0])
	if err != nil {
		t.Fatalf("OpenFile failed: %v", err)
	}
	_ = rc.Close()

	reg := NewRegistry(demo)
	if _, err := reg.Get(entity.SourceDemoSeed); err != nil {
		t.Fatalf("Registry.Get failed: %v", err)
	}
	if _, err := reg.Get(entity.SourceGitHub); err == nil {
		t.Fatal("expected error for unregistered connector")
	}
}
