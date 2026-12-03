package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/httputil"
)

// GitHubConnector reads repositories, branches, and files via GitHub REST API.
type GitHubConnector struct {
	baseURL string
	client  *http.Client
}

// NewGitHubConnector constructs a GitHub REST connector.
func NewGitHubConnector(baseURL string) (*GitHubConnector, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.github.com"
	}
	c, err := httputil.NewClient(httputil.ClientConfig{Timeout: 20 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("connectors.NewGitHubConnector: %w", err)
	}
	return &GitHubConnector{baseURL: strings.TrimRight(baseURL, "/"), client: c}, nil
}

func (g *GitHubConnector) Type() string { return string(entity.SourceGitHub) }

// TestConnection verifies the PAT/OAuth token and optional repository access.
func (g *GitHubConnector) TestConnection(ctx context.Context, cfg entity.SourceConfig) (entity.ConnectionInfo, error) {
	endpoint := g.baseURL + "/user"
	if cfg.Owner != "" && cfg.Repo != "" {
		endpoint = fmt.Sprintf("%s/repos/%s/%s", g.baseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	}
	var payload struct {
		Login    string `json:"login"`
		FullName string `json:"full_name"`
	}
	if err := g.getJSON(ctx, cfg.Token, endpoint, &payload); err != nil {
		return entity.ConnectionInfo{}, fmt.Errorf("github.TestConnection: %w", err)
	}
	who := payload.Login
	if who == "" {
		who = payload.FullName
	}
	return entity.ConnectionInfo{ConnectedAs: who, Summary: "GitHub API reachable"}, nil
}

// Browse lists accessible repositories or branches for the Sources Wizard.
func (g *GitHubConnector) Browse(ctx context.Context, cfg entity.SourceConfig, req entity.BrowseRequest) ([]entity.RemoteResource, error) {
	owner := firstNonEmpty(req.Owner, cfg.Owner)
	repo := firstNonEmpty(req.Repo, cfg.Repo)
	if req.Kind == "branch" && owner != "" && repo != "" {
		return g.listBranches(ctx, cfg.Token, owner, repo)
	}
	return g.listRepos(ctx, cfg.Token)
}

func (g *GitHubConnector) listRepos(ctx context.Context, token string) ([]entity.RemoteResource, error) {
	var repos []struct {
		FullName      string `json:"full_name"`
		Name          string `json:"name"`
		DefaultBranch string `json:"default_branch"`
	}
	if err := g.getJSON(ctx, token, g.baseURL+"/user/repos?per_page=50&sort=updated", &repos); err != nil {
		return nil, fmt.Errorf("github.listRepos: %w", err)
	}
	out := make([]entity.RemoteResource, 0, len(repos))
	for _, r := range repos {
		out = append(out, entity.RemoteResource{
			ID:       r.FullName,
			Name:     r.Name,
			Path:     r.FullName,
			Kind:     "repo",
			HasChild: true,
		})
	}
	return out, nil
}

func (g *GitHubConnector) listBranches(ctx context.Context, token, owner, repo string) ([]entity.RemoteResource, error) {
	var branches []struct {
		Name string `json:"name"`
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/branches?per_page=50", g.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	if err := g.getJSON(ctx, token, endpoint, &branches); err != nil {
		return nil, fmt.Errorf("github.listBranches: %w", err)
	}
	out := make([]entity.RemoteResource, 0, len(branches))
	for _, b := range branches {
		out = append(out, entity.RemoteResource{ID: b.Name, Name: b.Name, Path: b.Name, Kind: "branch"})
	}
	return out, nil
}

// ListFiles walks the Git tree recursively so deletions and renames are detected cleanly.
func (g *GitHubConnector) ListFiles(ctx context.Context, cfg entity.SourceConfig, _ string) (entity.InventoryResult, error) {
	branch := firstNonEmpty(cfg.Branch, "main")
	endpoint := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1",
		g.baseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(branch))

	var treeResp struct {
		SHA       string `json:"sha"`
		Truncated bool   `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int64  `json:"size"`
		} `json:"tree"`
	}
	if err := g.getJSON(ctx, cfg.Token, endpoint, &treeResp); err != nil {
		return entity.InventoryResult{}, fmt.Errorf("github.ListFiles: %w", err)
	}

	files := make([]entity.RemoteFileMeta, 0)
	for _, item := range treeResp.Tree {
		if item.Type != "blob" || !matchesPaths(item.Path, cfg.Paths) || !isSupportedExt(item.Path, cfg.Extensions) {
			continue
		}
		files = append(files, entity.RemoteFileMeta{
			ExternalID: item.Path,
			Title:      path.Base(item.Path),
			MimeType:   mimeByExt(item.Path),
			SourceURL:  fmt.Sprintf("https://github.com/%s/%s/blob/%s/%s", cfg.Owner, cfg.Repo, branch, item.Path),
			RemoteHash: item.SHA,
			SizeBytes:  item.Size,
		})
	}
	return entity.InventoryResult{Files: files, NextCursor: treeResp.SHA, Complete: !treeResp.Truncated}, nil
}

// OpenFile streams raw file bytes from GitHub Contents API.
func (g *GitHubConnector) OpenFile(ctx context.Context, cfg entity.SourceConfig, file entity.RemoteFileMeta) (io.ReadCloser, error) {
	branch := firstNonEmpty(cfg.Branch, "main")
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		g.baseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), escapeRelPath(file.ExternalID), url.QueryEscape(branch))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("github.OpenFile request: %w", err)
	}
	setGitHubHeaders(req, cfg.Token, "application/vnd.github.raw+json")

	resp, err := httputil.DoWithRetry(ctx, g.client, req, 2)
	if err != nil {
		return nil, fmt.Errorf("github.OpenFile do: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("github.OpenFile status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (g *GitHubConnector) getJSON(ctx context.Context, token, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	setGitHubHeaders(req, token, "application/vnd.github+json")
	resp, err := httputil.DoWithRetry(ctx, g.client, req, 2)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

func setGitHubHeaders(req *http.Request, token, accept string) {
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}
}

func escapeRelPath(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}
