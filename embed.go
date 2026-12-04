package raghub

import (
	"embed"
	"io/fs"
)

//go:embed all:web/dist
var embeddedWebFS embed.FS

//go:embed openapi.yaml
var embeddedOpenAPI []byte

// WebDistFS returns the embedded static frontend filesystem rooted at web/dist.
func WebDistFS() (fs.FS, error) {
	return fs.Sub(embeddedWebFS, "web/dist")
}

// OpenAPIYAML returns the embedded OpenAPI 3.1 specification bytes.
func OpenAPIYAML() []byte {
	return embeddedOpenAPI
}
