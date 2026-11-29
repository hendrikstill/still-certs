// Package app wires all still-certs modules into a single HTTP handler.
package app

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hendrikstill/still-certs/internal/acme"
	"github.com/hendrikstill/still-certs/internal/api"
	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/ca"
	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/notify"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/seal"
	"github.com/hendrikstill/still-certs/internal/settings"
	"github.com/hendrikstill/still-certs/internal/store"
	"github.com/hendrikstill/still-certs/internal/ui"
	"github.com/hendrikstill/still-certs/internal/version"
)

type Config struct {
	Listen      string `yaml:"listen"`
	ExternalURL string `yaml:"externalURL"`
	// DatabaseURL (postgres://…) selects PostgreSQL or CockroachDB, required in production. It may
	// carry a password, so STILL_CERTS_DATABASE_URL overrides it. Without it, still-certs uses the
	// SQLite file at DatabasePath, for evaluation on a single node.
	DatabaseURL  string `yaml:"databaseURL"`
	DatabasePath string `yaml:"databasePath"`
	// KeyEncryptionKey (32 bytes) encrypts secrets at rest. In the config file it is base64 under
	// keyEncryptionKey, or supplied via the STILL_CERTS_KEK environment variable.
	KeyEncryptionKey []byte     `yaml:"-"`
	OIDC             OIDCConfig `yaml:"oidc"`
	CA               CAConfig   `yaml:"ca"`
	// Tickets configures deep links from Grants to a ticket system such as Jira.
	Tickets TicketConfig `yaml:"tickets"`
	// Triage sets the thresholds of the Approver's Grant queues.
	Triage governance.Triage `yaml:"triage"`
	// Notifications configures e-mail delivery of domain events.
	Notifications NotificationConfig `yaml:"notifications"`
	Console       ConsoleConfig      `yaml:"console"`
	// FileSettings lists the console settings present in the config file, by path (e.g.
	// "notifications.webhooks"), even with an empty value. LoadConfig fills it; they are locked.
	FileSettings []string `yaml:"-"`
}

// ConsoleConfig controls what the web console may change. Settings with a value in this file
// are always locked in the console (ADR 0006).
type ConsoleConfig struct {
	// SettingsReadOnly locks every setting in the console, so the running configuration never drifts from Git.
	SettingsReadOnly bool `yaml:"settingsReadOnly"`
}

type NotificationConfig struct {
	// SMTP enables e-mail when smtp.host is set.
	SMTP notify.SMTPConfig `yaml:"smtp"`
	// PollInterval is how often new events and due deliveries are picked up (default 2s).
	PollInterval time.Duration `yaml:"pollInterval"`
	// Webhooks receive the events of all Teams in their categories, signed with their secret.
	Webhooks []WebhookConfig `yaml:"webhooks"`
	// ITSecurityMailbox receives waiting requests, escalations and 7-day Grant expiry warnings.
	ITSecurityMailbox string `yaml:"itSecurityMailbox"`
	// TimeZone is the IANA time zone for Digests and working days (default UTC); users can override it.
	TimeZone string `yaml:"timeZone"`
}

type WebhookConfig = notify.WebhookConfig

type TicketConfig = policy.TicketSystem

type OIDCConfig struct {
	Issuer      string `yaml:"issuer"`
	ClientID    string `yaml:"clientID"`
	GroupsClaim string `yaml:"groupsClaim"`
	// Role groups are exact values of the groups claim. Team groups are registered per Team.
	ApproverGroups []string `yaml:"approverGroups"`
	AdminGroups    []string `yaml:"adminGroups"`
	AuditorGroups  []string `yaml:"auditorGroups"`
}

// CAConfig selects how the Internal CA is set up. Mode "import" (default) loads an Issuing CA signed
// by an existing corporate root; mode "generate" creates a new Root CA and Issuing CA on first start
// and writes the root key to RootKeyOut for offline storage.
type CAConfig struct {
	Mode            string `yaml:"mode"`
	CommonName      string `yaml:"commonName"`
	RootKeyOut      string `yaml:"rootKeyOut"`
	IssuingCertFile string `yaml:"issuingCertFile"`
	IssuingKeyFile  string `yaml:"issuingKeyFile"`
	RootCertFile    string `yaml:"rootCertFile"`
}

// LoadConfig reads a YAML config file; STILL_CERTS_KEK overrides keyEncryptionKey and
// STILL_CERTS_DATABASE_URL overrides databaseURL.
func LoadConfig(path string) (Config, error) {
	var raw struct {
		Config           `yaml:",inline"`
		KeyEncryptionKey string `yaml:"keyEncryptionKey"`
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	cfg := raw.Config
	cfg.FileSettings = settings.PresentIn(&doc)
	kek := raw.KeyEncryptionKey
	if env := os.Getenv("STILL_CERTS_KEK"); env != "" {
		kek = env
	}
	if cfg.KeyEncryptionKey, err = base64.StdEncoding.DecodeString(kek); err != nil {
		return Config{}, fmt.Errorf("keyEncryptionKey must be base64: %w", err)
	}
	if env := os.Getenv("STILL_CERTS_DATABASE_URL"); env != "" {
		cfg.DatabaseURL = env
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8443"
	}
	return cfg, nil
}

type Option func(*App)

func WithClock(c clock.Clock) Option { return func(a *App) { a.clock = c } }

// WithMailer replaces the SMTP mailer, e.g. with a recording fake.
func WithMailer(m notify.Mailer) Option { return func(a *App) { a.mailer = m } }

// WithHTTPClient sets the client that delivers webhooks.
func WithHTTPClient(c *http.Client) Option { return func(a *App) { a.httpClient = c } }

type App struct {
	clock      clock.Clock
	mailer     notify.Mailer
	httpClient *http.Client
	notifier   *notify.Notifier
	db         *sql.DB
	ca         *ca.CA
	gov        *governance.Service
	handler    http.Handler
}

func New(ctx context.Context, cfg Config, opts ...Option) (*App, error) {
	a := &App{clock: clock.System{}}
	for _, o := range opts {
		o(a)
	}
	if cfg.ExternalURL == "" {
		return nil, errors.New("externalURL is required")
	}
	base := strings.TrimSuffix(cfg.ExternalURL, "/")
	sealer, err := seal.New(cfg.KeyEncryptionKey)
	if err != nil {
		return nil, err
	}
	if a.db, err = store.Open(ctx, store.Config{Path: cfg.DatabasePath, URL: cfg.DatabaseURL}); err != nil {
		return nil, err
	}
	if a.ca, err = a.loadCA(ctx, cfg.CA, sealer); err != nil {
		a.db.Close()
		return nil, fmt.Errorf("certificate authority: %w", err)
	}
	log := audit.New(a.db, a.clock)
	set, err := settings.New(ctx, a.db, log, a.clock, sealer, settings.File{
		Values: settings.Values{SMTP: cfg.Notifications.SMTP, ITSecurityMailbox: cfg.Notifications.ITSecurityMailbox,
			TimeZone: cfg.Notifications.TimeZone, Webhooks: cfg.Notifications.Webhooks, Tickets: cfg.Tickets, Triage: cfg.Triage},
		Present: cfg.FileSettings, ReadOnly: cfg.Console.SettingsReadOnly})
	if err != nil {
		a.db.Close()
		return nil, fmt.Errorf("settings: %w", err)
	}
	a.gov = governance.New(a.db, log, a.clock, sealer, a.ca, base, set.Governance)
	auth, err := identity.New(ctx, identity.Config(cfg.OIDC), a.clock, a.gov)
	if err != nil {
		a.db.Close()
		return nil, fmt.Errorf("oidc: %w", err)
	}

	live := set.Notify
	if a.mailer != nil {
		live = func() notify.Live { l := set.Notify(); l.Mailer = a.mailer; return l }
	}
	if live().Mailer == nil {
		slog.Warn("notifications: SMTP is not set up, e-mail is disabled")
	}
	a.notifier = notify.New(a.db, log, a.clock, a.gov, notify.Config{BaseURL: base, PollInterval: cfg.Notifications.PollInterval, HTTPClient: a.httpClient, Live: live})
	a.notifier.Start()

	mux := http.NewServeMux()
	mux.Handle("/acme/", acme.New(a.gov, a.db, a.clock, base))
	mux.Handle("/api/", api.New(a.gov, auth, log, a.notifier, set))
	mux.HandleFunc("GET /crl", a.crl)
	mux.HandleFunc("GET /ca/root.pem", a.rootPEM)
	mux.HandleFunc("GET /ca/issuing.pem", a.issuingPEM)
	mux.Handle("/", ui.New(ui.Config{Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID, ACMEDirectory: base + "/acme/directory", Version: version.String(), Tickets: set.Tickets}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	a.handler = mux
	return a, nil
}

func (a *App) Handler() http.Handler { return a.handler }

func (a *App) Close() error {
	a.notifier.Close()
	return a.db.Close()
}

const sealIssuingKey = "issuing-ca-key"

func (a *App) loadCA(ctx context.Context, cfg CAConfig, sealer *seal.Sealer) (*ca.CA, error) {
	switch cfg.Mode {
	case "", "import":
		return importCA(cfg)
	case "generate":
		return a.generatedCA(ctx, cfg, sealer)
	default:
		return nil, fmt.Errorf("unknown CA mode %q", cfg.Mode)
	}
}

func importCA(cfg CAConfig) (*ca.CA, error) {
	certPEM, err := os.ReadFile(cfg.IssuingCertFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(cfg.IssuingKeyFile)
	if err != nil {
		return nil, err
	}
	issuing, err := ca.ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := ca.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	var root *x509.Certificate
	if cfg.RootCertFile != "" {
		b, err := os.ReadFile(cfg.RootCertFile)
		if err != nil {
			return nil, err
		}
		if root, err = ca.ParseCertPEM(b); err != nil {
			return nil, err
		}
	}
	return ca.New(issuing, key, root)
}

// generatedCA loads the generated hierarchy from the database, creating it on first start.
// The root private key is written to RootKeyOut once and never stored.
func (a *App) generatedCA(ctx context.Context, cfg CAConfig, sealer *seal.Sealer) (*ca.CA, error) {
	var rootPEM, issPEM string
	var sealed []byte
	err := a.db.QueryRowContext(ctx, `SELECT root_pem, issuing_pem, issuing_key_sealed FROM ca_state WHERE id = 1`).Scan(&rootPEM, &issPEM, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return a.createCA(ctx, cfg, sealer)
	}
	if err != nil {
		return nil, err
	}
	root, err := ca.ParseCertPEM([]byte(rootPEM))
	if err != nil {
		return nil, err
	}
	issuing, err := ca.ParseCertPEM([]byte(issPEM))
	if err != nil {
		return nil, err
	}
	keyPEM, err := sealer.Open(sealed, sealIssuingKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt issuing key (wrong key encryption key?): %w", err)
	}
	key, err := ca.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	return ca.New(issuing, key, root)
}

func (a *App) createCA(ctx context.Context, cfg CAConfig, sealer *seal.Sealer) (*ca.CA, error) {
	if cfg.RootKeyOut == "" {
		return nil, errors.New("ca.rootKeyOut is required to generate a new Root CA")
	}
	name := cfg.CommonName
	if name == "" {
		name = "still-certs"
	}
	h, err := ca.Generate(name, a.clock.Now())
	if err != nil {
		return nil, err
	}
	rootKeyPEM, err := ca.KeyPEM(h.RootKey)
	if err != nil {
		return nil, err
	}
	issKeyPEM, err := ca.KeyPEM(h.IssuingKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.RootKeyOut), 0o700); err != nil {
		return nil, fmt.Errorf("write root key: %w", err)
	}
	f, err := os.OpenFile(cfg.RootKeyOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("write root key: %w", err)
	}
	if _, err := f.Write(rootKeyPEM); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO ca_state (id, root_pem, issuing_pem, issuing_key_sealed) VALUES (1, ?, ?, ?)`,
		string(ca.CertPEM(h.Root.Raw)), string(ca.CertPEM(h.Issuing.Raw)), sealer.Seal(issKeyPEM, sealIssuingKey)); err != nil {
		return nil, err
	}
	return ca.New(h.Issuing, h.IssuingKey, h.Root)
}

func (a *App) crl(w http.ResponseWriter, r *http.Request) {
	der, err := a.gov.CRL(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Write(der)
}

func (a *App) rootPEM(w http.ResponseWriter, r *http.Request) {
	if a.ca.Root == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(ca.CertPEM(a.ca.Root.Raw))
}

func (a *App) issuingPEM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(ca.CertPEM(a.ca.Issuing.Raw))
}
