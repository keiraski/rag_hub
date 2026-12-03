package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rag-hub/internal/domain/entity"
	"rag-hub/pkg/httputil"
)

// YandexDiskConnector reads folders and supported documents via Yandex Disk REST API.
type YandexDiskConnector struct {
	baseURL string
	client  *http.Client
}

// NewYandexDiskConnector constructs a Yandex Disk REST connector.
func NewYandexDiskConnector(baseURL string) (*YandexDiskConnector, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://cloud-api.yandex.net/v1/disk"
	}
	c, err := httputil.NewClient(httputil.ClientConfig{Timeout: 20 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("connectors.NewYandexDiskConnector: %w", err)
	}
	return &YandexDiskConnector{baseURL: strings.TrimRight(baseURL, "/"), client: c}, nil
}

func (y *YandexDiskConnector) Type() string { return string(entity.SourceYandexDisk) }

// TestConnection checks OAuth token validity against /v1/disk.
func (y *YandexDiskConnector) TestConnection(ctx context.Context, cfg entity.SourceConfig) (entity.ConnectionInfo, error) {
	var diskInfo struct {
		User struct {
			Login       string `json:"login"`
			DisplayName string `json:"display_name"`
		} `json:"user"`
	}
	if err := y.getJSON(ctx, cfg.Token, y.baseURL+"/", &diskInfo); err != nil {
		return entity.ConnectionInfo{}, fmt.Errorf("yandex_disk.TestConnection: %w", err)
	}
	who := firstNonEmpty(diskInfo.User.DisplayName, diskInfo.User.Login)
	return entity.ConnectionInfo{ConnectedAs: who, Summary: "Yandex Disk connected"}, nil
}

// Browse lists subfolders inside req.Path (defaulting to disk:/).
func (y *YandexDiskConnector) Browse(ctx context.Context, cfg entity.SourceConfig, req entity.BrowseRequest) ([]entity.RemoteResource, error) {
	targetPath := firstNonEmpty(req.Path, "disk:/")
	endpoint := fmt.Sprintf("%s/resources?path=%s&limit=100", y.baseURL, url.QueryEscape(targetPath))
	var res ydResource
	if err := y.getJSON(ctx, cfg.Token, endpoint, &res); err != nil {
		return nil, fmt.Errorf("yandex_disk.Browse: %w", err)
	}
	out := make([]entity.RemoteResource, 0)
	for _, item := range res.Embedded.Items {
		if item.Type == "dir" {
			out = append(out, entity.RemoteResource{
				ID:       item.ResourceID,
				Name:     item.Name,
				Path:     item.Path,
				Kind:     "folder",
				HasChild: true,
			})
		}
	}
	return out, nil
}

// ListFiles recursively lists supported files in configured Yandex Disk folders.
func (y *YandexDiskConnector) ListFiles(ctx context.Context, cfg entity.SourceConfig, _ string) (entity.InventoryResult, error) {
	folders := cfg.Folders
	if len(folders) == 0 {
		folders = []string{"disk:/"}
	}
	var all []entity.RemoteFileMeta
	for _, folder := range folders {
		if err := y.walkFolder(ctx, cfg, folder, &all); err != nil {
			return entity.InventoryResult{}, err
		}
	}
	return entity.InventoryResult{Files: all, Complete: true}, nil
}

func (y *YandexDiskConnector) walkFolder(ctx context.Context, cfg entity.SourceConfig, folder string, out *[]entity.RemoteFileMeta) error {
	offset := 0
	const pageLimit = 100
	for {
		endpoint := fmt.Sprintf("%s/resources?path=%s&limit=%d&offset=%d",
			y.baseURL, url.QueryEscape(folder), pageLimit, offset)
		var res ydResource
		if err := y.getJSON(ctx, cfg.Token, endpoint, &res); err != nil {
			return fmt.Errorf("yandex_disk.walkFolder(%s): %w", folder, err)
		}
		for _, item := range res.Embedded.Items {
			if item.Type == "dir" {
				if err := y.walkFolder(ctx, cfg, item.Path, out); err != nil {
					return err
				}
				continue
			}
			if !isSupportedExt(item.Name, cfg.Extensions) {
				continue
			}
			*out = append(*out, entity.RemoteFileMeta{
				ExternalID: firstNonEmpty(item.ResourceID, item.Path),
				Title:      item.Name,
				MimeType:   firstNonEmpty(item.MimeType, mimeByExt(item.Name)),
				SourceURL:  item.Path,
				RemoteHash: firstNonEmpty(item.SHA256, item.MD5),
				SizeBytes:  item.Size,
			})
		}
		if len(res.Embedded.Items) < pageLimit {
			break
		}
		offset += pageLimit
	}
	return nil
}

// OpenFile requests a temporary download href and streams the file content.
func (y *YandexDiskConnector) OpenFile(ctx context.Context, cfg entity.SourceConfig, file entity.RemoteFileMeta) (io.ReadCloser, error) {
	diskPath := firstNonEmpty(file.SourceURL, file.ExternalID)
	dlMetaURL := fmt.Sprintf("%s/resources/download?path=%s", y.baseURL, url.QueryEscape(diskPath))
	var link struct {
		Href string `json:"href"`
	}
	if err := y.getJSON(ctx, cfg.Token, dlMetaURL, &link); err != nil {
		return nil, fmt.Errorf("yandex_disk.OpenFile link: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link.Href, nil)
	if err != nil {
		return nil, fmt.Errorf("yandex_disk.OpenFile request: %w", err)
	}
	resp, err := httputil.DoWithRetry(ctx, y.client, req, 2)
	if err != nil {
		return nil, fmt.Errorf("yandex_disk.OpenFile do: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("yandex_disk.OpenFile status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (y *YandexDiskConnector) getJSON(ctx context.Context, token, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "OAuth "+strings.TrimSpace(token))
	resp, err := httputil.DoWithRetry(ctx, y.client, req, 2)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

type ydResource struct {
	ResourceID string `json:"resource_id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Type       string `json:"type"`
	MimeType   string `json:"mime_type"`
	MD5        string `json:"md5"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Embedded   struct {
		Items []ydResource `json:"items"`
	} `json:"_embedded"`
}
