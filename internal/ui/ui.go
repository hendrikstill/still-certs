// Package ui serves the embedded web console and the configuration it needs to sign users in.
package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"

	"github.com/hendrikstill/still-certs/internal/policy"
)

//go:embed static
var static embed.FS

type Config struct {
	Issuer   string
	ClientID string
	// Version is shown in the console.
	Version string
	// ACMEDirectory is the directory URL ACME clients must use, derived from externalURL.
	ACMEDirectory string
	// Tickets returns the ticket system in effect, which an Admin may change at any time.
	Tickets func() policy.TicketSystem
}

// browserConfig is exposed to the browser at /ui/config.json.
type browserConfig struct {
	Issuer        string              `json:"issuer"`
	ClientID      string              `json:"clientId"`
	ACMEDirectory string              `json:"acmeDirectory"`
	Version       string              `json:"version"`
	Tickets       policy.TicketSystem `json:"tickets"`
}

func New(cfg Config) http.Handler {
	files, _ := fs.Sub(static, "static")
	connect := "'self'"
	if u, err := url.Parse(cfg.Issuer); err == nil && u.Host != "" {
		connect += " " + u.Scheme + "://" + u.Host
	}
	csp := "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src " + connect + "; frame-ancestors 'none'"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ui/config.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(browserConfig{Issuer: cfg.Issuer, ClientID: cfg.ClientID, ACMEDirectory: cfg.ACMEDirectory, Version: cfg.Version, Tickets: cfg.Tickets()})
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy", csp)
		http.ServeFileFS(w, r, files, "index.html")
	})
	return mux
}
