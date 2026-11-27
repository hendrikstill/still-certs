// Package ui serves the embedded web console and the configuration it needs to sign users in.
package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/hendrikstill/still-certs/internal/policy"
)

//go:embed static
var static embed.FS

// Config is exposed to the browser at /ui/config.json.
type Config struct {
	Issuer   string              `json:"issuer"`
	ClientID string              `json:"clientId"`
	Tickets  policy.TicketSystem `json:"tickets"`
}

func New(cfg Config) http.Handler {
	files, _ := fs.Sub(static, "static")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ui/config.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(cfg)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src *; frame-ancestors 'none'")
		http.ServeFileFS(w, r, files, "index.html")
	})
	return mux
}
