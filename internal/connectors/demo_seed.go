package connectors

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

// DemoSeedConnector reads synthetic demo documents from a local directory.
type DemoSeedConnector struct {
	rootDir string
}

// NewDemoSeedConnector constructs an offline demo connector rooted at rootDir.
func NewDemoSeedConnector(rootDir string) *DemoSeedConnector {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "demo_data"
	}
	return &DemoSeedConnector{rootDir: rootDir}
}

func (d *DemoSeedConnector) Type() string { return string(entity.SourceDemoSeed) }

func (d *DemoSeedConnector) TestConnection(_ context.Context, _ entity.SourceConfig) (entity.ConnectionInfo, error) {
	if _, err := os.Stat(d.rootDir); err != nil {
		return entity.ConnectionInfo{}, fmt.Errorf("demo_seed.TestConnection: %w", err)
	}
	return entity.ConnectionInfo{ConnectedAs: "offline-demo", Summary: "Local synthetic corpus ready"}, nil
}

func (d *DemoSeedConnector) Browse(_ context.Context, _ entity.SourceConfig, _ entity.BrowseRequest) ([]entity.RemoteResource, error) {
	entries, err := os.ReadDir(d.rootDir)
	if err != nil {
		return nil, fmt.Errorf("demo_seed.Browse: %w", err)
	}
	var out []entity.RemoteResource
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, entity.RemoteResource{ID: e.Name(), Name: e.Name(), Path: e.Name(), Kind: "folder", HasChild: true})
		}
	}
	return out, nil
}

func (d *DemoSeedConnector) ListFiles(_ context.Context, cfg entity.SourceConfig, _ string) (entity.InventoryResult, error) {
	var files []entity.RemoteFileMeta
	err := filepath.WalkDir(d.rootDir, func(p string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(d.rootDir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if !isSupportedExt(relSlash, cfg.Extensions) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files = append(files, entity.RemoteFileMeta{
			ExternalID: relSlash,
			Title:      path.Base(relSlash),
			MimeType:   mimeByExt(relSlash),
			SourceURL:  "demo://" + relSlash,
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime(),
		})
		return nil
	})
	if err != nil {
		return entity.InventoryResult{}, fmt.Errorf("demo_seed.ListFiles: %w", err)
	}
	return entity.InventoryResult{Files: files, Complete: true}, nil
}

func (d *DemoSeedConnector) OpenFile(_ context.Context, _ entity.SourceConfig, file entity.RemoteFileMeta) (io.ReadCloser, error) {
	clean := filepath.Clean(filepath.FromSlash(file.ExternalID))
	if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return nil, fmt.Errorf("demo_seed.OpenFile: invalid path %q", file.ExternalID)
	}
	f, err := os.Open(filepath.Join(d.rootDir, clean))
	if err != nil {
		return nil, fmt.Errorf("demo_seed.OpenFile: %w", err)
	}
	return f, nil
}

// Registry maps source types to configured SourceConnector implementations.
type Registry struct {
	items map[entity.SourceType]ports.SourceConnector
}

// NewRegistry creates a connector Registry.
func NewRegistry(connectors ...ports.SourceConnector) *Registry {
	m := make(map[entity.SourceType]ports.SourceConnector, len(connectors))
	for _, c := range connectors {
		m[entity.SourceType(c.Type())] = c
	}
	return &Registry{items: m}
}

// Get returns the connector for sourceType.
func (r *Registry) Get(sourceType entity.SourceType) (ports.SourceConnector, error) {
	c, ok := r.items[sourceType]
	if !ok {
		return nil, fmt.Errorf("connectors.Registry: unsupported source_type %q", sourceType)
	}
	return c, nil
}

func matchesPaths(filePath string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		trimmed := strings.TrimPrefix(strings.TrimSpace(p), "/")
		if trimmed == "" || strings.HasPrefix(filePath, trimmed) {
			return true
		}
	}
	return false
}

func isSupportedExt(filePath string, allowed []string) bool {
	ext := strings.ToLower(path.Ext(filePath))
	if len(allowed) > 0 {
		for _, a := range allowed {
			if strings.ToLower(strings.TrimSpace(a)) == ext {
				return true
			}
		}
		return false
	}
	switch ext {
	case ".pdf", ".docx", ".md", ".markdown", ".txt", ".html", ".htm":
		return true
	default:
		return false
	}
}

func mimeByExt(filePath string) string {
	switch strings.ToLower(path.Ext(filePath)) {
	case ".pdf":
		return "application/pdf"
	case ".docx":
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case ".md", ".markdown":
		return "text/markdown"
	case ".html", ".htm":
		return "text/html"
	default:
		return "text/plain"
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
