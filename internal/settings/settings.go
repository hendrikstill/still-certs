// Package settings holds the operational settings Admins may change in the web console (ADR 0006).
// Each setting comes from the config file, else the console (stored in the database), else its
// default. A setting with a value in the config file is locked in the console.
package settings

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/notify"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/seal"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Values are the settings that can be changed in the console.
type Values struct {
	SMTP              notify.SMTPConfig
	ITSecurityMailbox string
	TimeZone          string
	Webhooks          []notify.WebhookConfig
	Tickets           policy.TicketSystem
	Triage            governance.Triage
}

// Sources of a setting's value.
const (
	SourceFile    = "file"
	SourceConsole = "console"
	SourceDefault = "default"
)

type snapshot struct {
	values  Values
	sources map[string]string
	mailer  notify.Mailer
	tz      *time.Location
}

type Service struct {
	db       *sql.DB
	audit    *audit.Log
	clock    clock.Clock
	sealer   *seal.Sealer
	file     Values
	readOnly bool
	// fromFile holds the settings present in the file; the console cannot change them.
	fromFile map[string]bool

	// mu serialises console changes; console holds each console-set setting in its own Values.
	mu      sync.Mutex
	console map[string]Values
	cur     atomic.Pointer[snapshot]
}

// File holds the settings from the config file.
type File struct {
	Values Values
	// Present lists the config paths of settings present in the file, even when empty.
	Present []string
	// ReadOnly locks every setting in the console.
	ReadOnly bool
}

// PresentIn returns the config paths of the settings present in a parsed config file.
func PresentIn(doc *yaml.Node) []string {
	var out []string
	for _, st := range all {
		n := doc
		if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
			n = n.Content[0]
		}
		for _, part := range strings.Split(st.configPath(), ".") {
			n = mapValue(n, part)
		}
		if n != nil {
			out = append(out, st.configPath())
		}
	}
	return out
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// New validates the file's settings and loads those set in the console.
func New(ctx context.Context, db *sql.DB, log *audit.Log, c clock.Clock, sealer *seal.Sealer, file File) (*Service, error) {
	s := &Service{db: db, audit: log, clock: c, sealer: sealer, file: file.Values, readOnly: file.ReadOnly, fromFile: map[string]bool{}, console: map[string]Values{}}
	for _, st := range all {
		inFile := st.inFile(file.Values)
		s.fromFile[st.key] = inFile || slices.Contains(file.Present, st.configPath())
		if !inFile {
			continue
		}
		v, err := st.validate(file.Values)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", st.configPath(), err)
		}
		st.take(&s.file, v)
	}
	stored, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	for _, st := range all {
		if raw, ok := stored[st.key]; ok {
			v, err := st.unseal(raw, sealer)
			if err != nil {
				return nil, fmt.Errorf("console setting %s: %w", st.key, err)
			}
			s.console[st.key] = v
		}
	}
	snap, err := s.effective(s.console)
	if err != nil {
		return nil, err
	}
	s.cur.Store(snap)
	return s, nil
}

func (s *Service) load(ctx context.Context) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = []byte(v)
	}
	return out, rows.Err()
}

func defaults() Values {
	return Values{TimeZone: "UTC", Triage: governance.Triage{}.WithDefaults()}
}

func (s *Service) effective(console map[string]Values) (*snapshot, error) {
	snap := &snapshot{values: defaults(), sources: map[string]string{}}
	for _, st := range all {
		v, ok := console[st.key]
		switch {
		case s.fromFile[st.key]:
			st.take(&snap.values, s.file)
			snap.sources[st.key] = SourceFile
		case ok:
			st.take(&snap.values, v)
			snap.sources[st.key] = SourceConsole
		default:
			snap.sources[st.key] = SourceDefault
		}
	}
	snap.values.Triage = snap.values.Triage.WithDefaults()
	var err error
	if snap.tz, err = time.LoadLocation(snap.values.TimeZone); err != nil {
		return nil, err
	}
	if snap.values.SMTP.Host != "" {
		m, err := notify.NewSMTP(snap.values.SMTP)
		if err != nil {
			return nil, err
		}
		snap.mailer = m
	}
	return snap, nil
}

// Notify returns the settings the notifier uses right now.
func (s *Service) Notify() notify.Live {
	c := s.cur.Load()
	return notify.Live{Mailer: c.mailer, ITSecurityMailbox: c.values.ITSecurityMailbox, TimeZone: c.tz, Webhooks: c.values.Webhooks}
}

// Governance returns the settings Grant governance uses right now.
func (s *Service) Governance() governance.Live {
	c := s.cur.Load()
	return governance.Live{Tickets: c.values.Tickets, Triage: c.values.Triage}
}

// Tickets returns the ticket system the web console links to.
func (s *Service) Tickets() policy.TicketSystem { return s.cur.Load().values.Tickets }

// Setting is one setting as shown in the console; secrets are reported only as set or not.
type Setting struct {
	Source string `json:"source"`
	Locked bool   `json:"locked"`
	Value  any    `json:"value"`
}

type View struct {
	ReadOnly bool               `json:"readOnly"`
	Settings map[string]Setting `json:"settings"`
}

func canRead(p identity.Principal) error {
	if !p.Admin && !p.Auditor {
		return &governance.Error{Kind: governance.KindForbidden, Msg: "only Admins and Auditors may see settings"}
	}
	return nil
}

// View returns every setting with its source.
func (s *Service) View(p identity.Principal) (View, error) {
	if err := canRead(p); err != nil {
		return View{}, err
	}
	return s.view(s.cur.Load()), nil
}

func (s *Service) view(c *snapshot) View {
	v := View{ReadOnly: s.readOnly, Settings: map[string]Setting{}}
	for _, st := range all {
		v.Settings[st.key] = Setting{Source: c.sources[st.key], Locked: s.readOnly || s.fromFile[st.key], Value: st.view(c.values)}
	}
	return v
}

// Change is one changed setting in the settings.changed audit event.
type Change struct {
	Setting       string `json:"setting"`
	Old           any    `json:"old"`
	New           any    `json:"new"`
	SecretChanged bool   `json:"secretChanged,omitempty"`
	// Reset is set when the console value was removed, so the default applies.
	Reset bool `json:"reset,omitempty"`
}

// Update changes settings in the console. Each key of patch replaces a whole setting;
// null resets it to its default. Omitted secrets keep their current value.
func (s *Service) Update(ctx context.Context, p identity.Principal, patch map[string]json.RawMessage) (View, error) {
	if !p.Admin {
		return View{}, &governance.Error{Kind: governance.KindForbidden, Msg: "only Admins may change settings"}
	}
	if s.readOnly {
		return View{}, &governance.Error{Kind: governance.KindConflict, Msg: "settings are read-only: console.settingsReadOnly is set in the config file"}
	}
	if len(patch) == 0 {
		return View{}, invalid("no settings given")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.cur.Load()
	console := maps.Clone(s.console)
	for k, raw := range patch {
		st, ok := byKey(k)
		switch {
		case !ok:
			return View{}, invalid("unknown setting %q", k)
		case s.fromFile[st.key]:
			return View{}, &governance.Error{Kind: governance.KindConflict, Msg: fmt.Sprintf("%s is set in the config file", k)}
		case bytes.Equal(bytes.TrimSpace(raw), []byte("null")):
			delete(console, k)
		default:
			v, err := st.parse(raw, cur.values)
			if err == nil {
				v, err = st.validate(v)
			}
			if err != nil {
				return View{}, invalid("%s: %v", k, err)
			}
			console[k] = v
		}
	}
	next, err := s.effective(console)
	if err != nil {
		return View{}, invalid("%v", err)
	}
	var changes []Change
	for _, st := range all {
		o, n := st.view(cur.values), st.view(next.values)
		secret := st.secret(cur.values) != st.secret(next.values)
		moved := cur.sources[st.key] != next.sources[st.key]
		if secret || moved || !jsonEqual(o, n) {
			changes = append(changes, Change{Setting: st.key, Old: o, New: n, SecretChanged: secret, Reset: moved && next.sources[st.key] == SourceDefault})
		}
	}
	if len(changes) > 0 {
		if err := s.store(ctx, p, console, changes); err != nil {
			return View{}, err
		}
	}
	s.console = console
	s.cur.Store(next)
	return s.view(next), nil
}

func (s *Service) store(ctx context.Context, p identity.Principal, console map[string]Values, changes []Change) error {
	return store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		now := s.clock.Now().UnixNano()
		for _, c := range changes {
			st, _ := byKey(c.Setting)
			v, ok := console[c.Setting]
			if !ok {
				if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, c.Setting); err != nil {
					return err
				}
				continue
			}
			b, err := json.Marshal(st.seal(v, s.sealer))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
				c.Setting, string(b), now, p.Subject); err != nil {
				return err
			}
		}
		if err := s.audit.Append(ctx, tx, "user:"+p.Subject, "settings.changed", "settings", map[string]any{"changes": changes}); err != nil {
			return err
		}
		return nil
	})
}

// Export returns every setting's effective value as config-file YAML, without secrets.
func (s *Service) Export(p identity.Principal) (string, error) {
	if err := canRead(p); err != nil {
		return "", err
	}
	c := s.cur.Load()
	doc := map[string]any{}
	notifications := map[string]any{}
	for _, st := range all {
		parent := doc
		if st.notification {
			parent = notifications
		}
		parent[st.key] = st.export(c.values)
	}
	doc["notifications"] = notifications
	var buf bytes.Buffer
	buf.WriteString("# Settings exported from the still-certs console. Every setting is included, so the console\n# can change none of them once this file is in use. Secrets are not exported: add\n# notifications.smtp.password and each webhook's secret before use.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func invalid(format string, args ...any) error {
	return &governance.Error{Kind: governance.KindInvalid, Msg: fmt.Sprintf(format, args...)}
}

func byKey(k string) (setting, bool) {
	i := slices.IndexFunc(all, func(s setting) bool { return s.key == k })
	if i < 0 {
		return setting{}, false
	}
	return all[i], true
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
