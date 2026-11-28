// Package governance owns Zones, Certificate Profiles, Grants, EAB Tokens, ACME Accounts and
// Certificates, and enforces who may do what with them.
package governance

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/ca"
	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/paging"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/seal"
	"github.com/hendrikstill/still-certs/internal/store"
)

type Kind int

const (
	KindInvalid Kind = iota + 1
	KindNotFound
	KindForbidden
	KindConflict
	KindUnauthorized       // an ACME Account may not perform the operation
	KindRejectedIdentifier // a name is not covered by the Grant or its Zones
	KindBadCSR
)

type Error struct {
	Kind Kind
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func errf(k Kind, format string, args ...any) error {
	return &Error{Kind: k, Msg: fmt.Sprintf(format, args...)}
}

// KindOf returns the Kind of a governance error, or 0 for unexpected errors.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return 0
}

const (
	GrantPending  = "pending"
	GrantApproved = "approved"
	GrantRejected = "rejected"
	GrantRevoked  = "revoked"
	GrantExpired  = "expired"

	AccountValid       = "valid"
	AccountDeactivated = "deactivated"

	DefaultEABTokenTTL = 24 * time.Hour

	sealEAB = "eab-hmac"
)

type Service struct {
	db        *sql.DB
	audit     *audit.Log
	clock     clock.Clock
	sealer    *seal.Sealer
	ca        *ca.CA
	crlURL    string
	issuerURL string
	eabTTL    time.Duration
	live      func() Live
}

// Live are the settings an Admin can change while still-certs runs (ADR 0006).
type Live struct {
	Tickets policy.TicketSystem
	Triage  Triage
}

func New(db *sql.DB, log *audit.Log, c clock.Clock, s *seal.Sealer, authority *ca.CA, baseURL string, live func() Live) *Service {
	return &Service{db: db, audit: log, clock: c, sealer: s, ca: authority, crlURL: baseURL + "/crl", issuerURL: baseURL + "/ca/issuing.pem", eabTTL: DefaultEABTokenTTL, live: live}
}

func (s *Service) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func userActor(p identity.Principal) string { return "user:" + p.Subject }
func accountActor(id string) string         { return "acme-account:" + id }

func newID(prefix string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func unix(t time.Time) int64 { return t.UnixNano() }

func fromUnix(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.Unix(0, n.Int64).UTC()
	return &t
}

func canRead(p identity.Principal, team string) bool {
	return p.MemberOf(team) || p.Approver || p.Auditor || p.Admin
}

// ---- Certificate Profiles ----

func (s *Service) CreateProfile(ctx context.Context, p identity.Principal, prof policy.Profile) (policy.Profile, error) {
	if !p.Approver {
		return prof, errf(KindForbidden, "only IT-Security may define Certificate Profiles")
	}
	if err := prof.Normalize(); err != nil {
		return prof, errf(KindInvalid, "%v", err)
	}
	spec, _ := json.Marshal(prof)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := loadProfile(ctx, tx, prof.Name); err == nil {
			return errf(KindConflict, "profile %q already exists", prof.Name)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO profiles (name, spec) VALUES (?, ?)`, prof.Name, string(spec)); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "profile.created", "profile:"+prof.Name, prof)
	})
	return prof, err
}

func loadProfile(ctx context.Context, db store.DBTX, name string) (policy.Profile, error) {
	var spec string
	var prof policy.Profile
	err := db.QueryRowContext(ctx, `SELECT spec FROM profiles WHERE name = ?`, name).Scan(&spec)
	if err == sql.ErrNoRows {
		return prof, errf(KindNotFound, "profile %q not found", name)
	}
	if err != nil {
		return prof, err
	}
	return prof, json.Unmarshal([]byte(spec), &prof)
}

// ListProfiles returns all Certificate Profiles; every authenticated user may read them.
func (s *Service) ListProfiles(ctx context.Context) ([]policy.Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT spec FROM profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []policy.Profile{}
	for rows.Next() {
		var spec string
		var prof policy.Profile
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(spec), &prof); err != nil {
			return nil, err
		}
		out = append(out, prof)
	}
	return out, rows.Err()
}

// ---- Zones ----

type Zone struct {
	Name string `json:"name"`
	Team string `json:"team"`
}

func (s *Service) AssignZone(ctx context.Context, p identity.Principal, name, team string) (Zone, error) {
	if !p.Approver {
		return Zone{}, errf(KindForbidden, "only IT-Security may assign Zones")
	}
	n, err := policy.NormalizeName(name)
	if err != nil || policy.IsWildcard(n) {
		return Zone{}, errf(KindInvalid, "invalid zone name %q", name)
	}
	team = strings.TrimSpace(team)
	if team == "" {
		return Zone{}, errf(KindInvalid, "team is required")
	}
	z := Zone{Name: n, Team: team}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := activeTeam(ctx, tx, team); err != nil {
			return err
		}
		var owner string
		switch err := tx.QueryRowContext(ctx, `SELECT team FROM zones WHERE name = ?`, n).Scan(&owner); {
		case err == nil:
			return errf(KindConflict, "zone %q already belongs to team %q", n, owner)
		case err != sql.ErrNoRows:
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO zones (name, team) VALUES (?, ?)`, n, team); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "zone.assigned", "zone:"+n, z)
	})
	return z, err
}

func (s *Service) ListZones(ctx context.Context, p identity.Principal) ([]Zone, error) {
	zones, err := loadZones(ctx, s.db)
	if err != nil {
		return nil, err
	}
	out := []Zone{}
	for name, team := range zones {
		if canRead(p, team) {
			out = append(out, Zone{Name: name, Team: team})
		}
	}
	slices.SortFunc(out, func(a, b Zone) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func loadZones(ctx context.Context, db store.DBTX) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name, team FROM zones`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	zones := map[string]string{}
	for rows.Next() {
		var n, t string
		if err := rows.Scan(&n, &t); err != nil {
			return nil, err
		}
		zones[n] = t
	}
	return zones, rows.Err()
}

// ---- Grants ----

type Grant struct {
	ID          string     `json:"id"`
	Team        string     `json:"team"`
	Names       []string   `json:"names"`
	Profile     string     `json:"profile"`
	Status      string     `json:"status"`
	RequestedBy string     `json:"requestedBy"`
	DecidedBy   string     `json:"decidedBy,omitempty"`
	Comment     string     `json:"comment,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	DecidedAt   *time.Time `json:"decidedAt,omitempty"`
	ApprovedAt  *time.Time `json:"approvedAt,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	// CommonName and Organization form the Certificate Subject; every name is also a SAN.
	CommonName   string `json:"commonName"`
	Organization string `json:"organization,omitempty"`
	// NotificationAddresses receive the Grant's notifications in the categories they subscribe to.
	NotificationAddresses []policy.NotificationAddress `json:"notificationAddresses"`
	Tickets               []TicketRef                  `json:"tickets"`
	// Justification is why the requester needs the Grant, shown to Approvers.
	Justification string `json:"justification,omitempty"`
	// Machines counts the active Machines; LastIssuedAt is the newest Certificate's issuance.
	Machines     int        `json:"machines"`
	LastIssuedAt *time.Time `json:"lastIssuedAt,omitempty"`
}

// TicketRef is a ticket key with its deep link into the configured ticket system.
type TicketRef struct {
	Key string `json:"key"`
	URL string `json:"url,omitempty"`
}

func (s *Service) ticketRefs(keys []string) []TicketRef {
	out, tickets := []TicketRef{}, s.live().Tickets
	for _, k := range keys {
		out = append(out, TicketRef{Key: k, URL: tickets.Link(k)})
	}
	return out
}

func (g Grant) active() bool { return g.Status == GrantApproved }

type GrantRequest struct {
	Team                  string                       `json:"team"`
	Names                 []string                     `json:"names"`
	Profile               string                       `json:"profile"`
	CommonName            string                       `json:"commonName,omitempty"`
	Organization          string                       `json:"organization,omitempty"`
	NotificationAddresses []policy.NotificationAddress `json:"notificationAddresses"`
	Tickets               []string                     `json:"tickets,omitempty"`
	Justification         string                       `json:"justification,omitempty"`
}

func (s *Service) RequestGrant(ctx context.Context, p identity.Principal, req GrantRequest) (Grant, error) {
	if !p.MemberOf(req.Team) {
		return Grant{}, errf(KindForbidden, "you are not a member of team %q", req.Team)
	}
	if len(req.Names) == 0 {
		return Grant{}, errf(KindInvalid, "at least one name is required")
	}
	var names []string
	for _, raw := range req.Names {
		n, err := policy.NormalizeName(raw)
		if err != nil {
			return Grant{}, errf(KindInvalid, "%v", err)
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	cn, err := commonName(req.CommonName, names)
	if err != nil {
		return Grant{}, err
	}
	addresses, err := policy.NormalizeAddresses(req.NotificationAddresses, false)
	if err != nil {
		return Grant{}, errf(KindInvalid, "%v", err)
	}
	keys, err := s.live().Tickets.NormalizeKeys(req.Tickets)
	if err != nil {
		return Grant{}, errf(KindInvalid, "%v", err)
	}
	now := s.clock.Now()
	g := Grant{ID: newID("grt_"), Team: req.Team, Names: names, Profile: req.Profile, Status: GrantPending, RequestedBy: p.Subject, CreatedAt: now.UTC(),
		CommonName: cn, Organization: strings.TrimSpace(req.Organization), NotificationAddresses: addresses, Tickets: s.ticketRefs(keys), Justification: strings.TrimSpace(req.Justification)}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		prof, err := loadProfile(ctx, tx, req.Profile)
		if KindOf(err) == KindNotFound {
			return errf(KindInvalid, "%v", err)
		} else if err != nil {
			return err
		}
		zones, err := loadZones(ctx, tx)
		if err != nil {
			return err
		}
		for _, n := range names {
			if policy.IsWildcard(n) && !prof.AllowWildcards {
				return errf(KindInvalid, "profile %q does not allow wildcard names (%s)", prof.Name, n)
			}
			if owner, ok := policy.ZoneOwner(zones, n); !ok || owner != req.Team {
				return errf(KindInvalid, "name %s is outside the Zones of team %q", n, req.Team)
			}
			if !prof.AllowsName(n) {
				return errf(KindInvalid, "name %s is outside the allowed suffixes %v of profile %q", n, prof.AllowedSuffixes, prof.Name)
			}
		}
		switch {
		case g.Organization == "" && len(prof.Organizations) > 0:
			return errf(KindInvalid, "profile %q requires an Organization, one of %v", prof.Name, prof.Organizations)
		case g.Organization != "" && !slices.Contains(prof.Organizations, g.Organization):
			return errf(KindInvalid, "organization %q is not allowed by profile %q", g.Organization, prof.Name)
		}
		namesJSON, _ := json.Marshal(names)
		contactsJSON, _ := json.Marshal(addresses)
		ticketsJSON, _ := json.Marshal(keys)
		if _, err := tx.ExecContext(ctx, `INSERT INTO grants (id, team, names, profile, status, requested_by, created_at, common_name, organization, contacts, tickets, justification) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Team, string(namesJSON), g.Profile, g.Status, g.RequestedBy, unix(now), g.CommonName, g.Organization, string(contactsJSON), string(ticketsJSON), g.Justification); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "grant.requested", "grant:"+g.ID, req)
	})
	return g, err
}

// SetNotificationCategories changes which categories each of a Grant's Notification Addresses receives.
// It takes effect immediately; adding or removing addresses needs a Grant Revision.
func (s *Service) SetNotificationCategories(ctx context.Context, p identity.Principal, id string, addresses []policy.NotificationAddress) (Grant, error) {
	var g Grant
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if g, err = s.loadGrant(ctx, tx, id); err != nil {
			return err
		}
		if !canRead(p, g.Team) {
			return errf(KindNotFound, "grant %q not found", id)
		}
		if !p.MemberOf(g.Team) {
			return errf(KindForbidden, "only members of team %q may change its notification categories", g.Team)
		}
		next, err := policy.NormalizeAddresses(addresses, false)
		if err != nil {
			return errf(KindInvalid, "%v", err)
		}
		if !sameAddresses(g.NotificationAddresses, next) {
			return errf(KindInvalid, "adding or removing notification addresses needs a Grant Revision; only categories can change here")
		}
		b, _ := json.Marshal(next)
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET contacts = ? WHERE id = ?`, string(b), id); err != nil {
			return err
		}
		g.NotificationAddresses = next
		return s.audit.Append(ctx, tx, userActor(p), "grant.notification_categories_changed", "grant:"+id, map[string]any{"notificationAddresses": next})
	})
	return g, err
}

// sameAddresses reports whether a and b hold the same addresses, ignoring order and categories.
func sameAddresses(a, b []policy.NotificationAddress) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y policy.NotificationAddress) bool { return y.Address == x.Address }) {
			return false
		}
	}
	return true
}

// commonName validates the requested CN, defaulting to the first non-wildcard name.
func commonName(requested string, names []string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		for _, n := range names {
			if !policy.IsWildcard(n) {
				return n, nil
			}
		}
		return "", nil
	}
	cn, err := policy.NormalizeName(requested)
	if err != nil || policy.IsWildcard(cn) || !slices.Contains(names, cn) {
		return "", errf(KindInvalid, "common name %q must be one of the Grant's non-wildcard names", requested)
	}
	return cn, nil
}

// Correlated subqueries on the grants table: the Grant's active Machines and its last issuance.
const (
	grantMachinesSQL   = `(SELECT COUNT(*) FROM acme_accounts a WHERE a.grant_id = grants.id AND a.status != '` + AccountDeactivated + `')`
	grantLastIssuedSQL = `(SELECT MAX(c.not_before) FROM certificates c WHERE c.grant_id = grants.id)`
)

const grantColumns = `id, team, names, profile, status, requested_by, decided_by, comment, created_at, approved_at, expires_at, common_name, organization, contacts, tickets, justification, decided_at, revoked_at,
	` + grantMachinesSQL + `, ` + grantLastIssuedSQL

func (s *Service) scanGrant(row scanner) (Grant, error) {
	var g Grant
	var names, contacts, tickets string
	var created int64
	var approved, expires, decided, revoked, lastIssued sql.NullInt64
	err := row.Scan(&g.ID, &g.Team, &names, &g.Profile, &g.Status, &g.RequestedBy, &g.DecidedBy, &g.Comment, &created, &approved, &expires, &g.CommonName, &g.Organization, &contacts, &tickets, &g.Justification, &decided, &revoked,
		&g.Machines, &lastIssued)
	if err != nil {
		return g, err
	}
	json.Unmarshal([]byte(names), &g.Names)
	g.NotificationAddresses = []policy.NotificationAddress{}
	json.Unmarshal([]byte(contacts), &g.NotificationAddresses)
	var keys []string
	json.Unmarshal([]byte(tickets), &keys)
	g.Tickets = s.ticketRefs(keys)
	g.CreatedAt = time.Unix(0, created).UTC()
	g.ApprovedAt, g.ExpiresAt, g.DecidedAt, g.RevokedAt, g.LastIssuedAt = fromUnix(approved), fromUnix(expires), fromUnix(decided), fromUnix(revoked), fromUnix(lastIssued)
	if g.Status == GrantApproved && g.ExpiresAt != nil && !s.clock.Now().Before(*g.ExpiresAt) {
		g.Status = GrantExpired
	}
	return g, nil
}

func (s *Service) loadGrant(ctx context.Context, db store.DBTX, id string) (Grant, error) {
	g, err := s.scanGrant(db.QueryRowContext(ctx, `SELECT `+grantColumns+` FROM grants WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return g, errf(KindNotFound, "grant %q not found", id)
	}
	return g, err
}

func (s *Service) GetGrant(ctx context.Context, p identity.Principal, id string) (Grant, error) {
	g, err := s.loadGrant(ctx, s.db, id)
	if err != nil {
		return g, err
	}
	if !canRead(p, g.Team) {
		return Grant{}, errf(KindNotFound, "grant %q not found", id)
	}
	return g, nil
}

type GrantFilter struct {
	Status string
	Team   string
	// Queue is one of Queues; Q searches names, Team and ticket keys.
	Queue string
	Q     string
}

// ListGrants returns a page of the Grants the principal may read, newest first.
func (s *Service) ListGrants(ctx context.Context, p identity.Principal, f GrantFilter, page paging.Request) (paging.Page[Grant], error) {
	var w where
	w.readableTeams(p, "team")
	w.addIf(f.Team, "team = ?")
	now := unix(s.clock.Now())
	switch f.Status {
	case "":
	case GrantApproved:
		w.add("status = ? AND (expires_at IS NULL OR expires_at > ?)", GrantApproved, now)
	case GrantExpired:
		w.add("status = ? AND expires_at <= ?", GrantApproved, now)
	default:
		w.add("status = ?", f.Status)
	}
	if f.Queue != "" {
		cond, args, ok := s.queueCond(f.Queue)
		if !ok {
			return paging.Page[Grant]{}, errf(KindInvalid, "unknown queue %q, want one of %v", f.Queue, Queues)
		}
		w.add(cond, args...)
	}
	w.addSearch(f.Q)
	cond, args, tail := page.SQL("created_at", "id")
	w.add(cond, args...)
	rows, err := s.db.QueryContext(ctx, `SELECT `+grantColumns+` FROM grants`+w.String()+tail, w.args...)
	if err != nil {
		return paging.Page[Grant]{}, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		g, err := s.scanGrant(rows)
		if err != nil {
			return paging.Page[Grant]{}, err
		}
		out = append(out, g)
	}
	return paging.Finish(page, out, func(g Grant) paging.Key { return paging.Key{K: unix(g.CreatedAt), ID: g.ID} }), rows.Err()
}

type Decision struct {
	Comment string `json:"comment"`
}

func (s *Service) ApproveGrant(ctx context.Context, p identity.Principal, id string, d Decision) (Grant, error) {
	return s.decide(ctx, p, id, d, true)
}

func (s *Service) RejectGrant(ctx context.Context, p identity.Principal, id string, d Decision) (Grant, error) {
	return s.decide(ctx, p, id, d, false)
}

func (s *Service) decide(ctx context.Context, p identity.Principal, id string, d Decision, approve bool) (Grant, error) {
	if !p.Approver {
		return Grant{}, errf(KindForbidden, "only IT-Security may decide on Grants")
	}
	var g Grant
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if g, err = s.loadGrant(ctx, tx, id); err != nil {
			return err
		}
		if g.Status != GrantPending {
			return errf(KindConflict, "grant is %s, not pending", g.Status)
		}
		if g.RequestedBy == p.Subject {
			return errf(KindForbidden, "you cannot decide on a Grant you requested")
		}
		now := s.clock.Now().UTC()
		g.DecidedBy, g.Comment, g.DecidedAt = p.Subject, d.Comment, &now
		action := "grant.rejected"
		if approve {
			prof, err := loadProfile(ctx, tx, g.Profile)
			if err != nil {
				return err
			}
			exp := now.Add(time.Duration(prof.GrantLifetime))
			g.Status, g.ApprovedAt, g.ExpiresAt, action = GrantApproved, &now, &exp, "grant.approved"
			_, err = tx.ExecContext(ctx, `UPDATE grants SET status = ?, decided_by = ?, comment = ?, decided_at = ?, approved_at = ?, expires_at = ? WHERE id = ?`,
				g.Status, g.DecidedBy, g.Comment, unix(now), unix(now), unix(exp), g.ID)
			if err != nil {
				return err
			}
		} else {
			g.Status = GrantRejected
			if _, err := tx.ExecContext(ctx, `UPDATE grants SET status = ?, decided_by = ?, comment = ?, decided_at = ? WHERE id = ?`, g.Status, g.DecidedBy, g.Comment, unix(now), g.ID); err != nil {
				return err
			}
		}
		return s.audit.Append(ctx, tx, userActor(p), action, "grant:"+g.ID, d)
	})
	return g, err
}

type GrantRevocation struct {
	RevokeCertificates bool   `json:"revokeCertificates"`
	Comment            string `json:"comment"`
}

// RevokeGrant always deactivates the Grant's ACME Accounts; revoking its Certificates is optional.
// IT-Security may revoke any Grant, a Team Admin the Grants of their Team.
func (s *Service) RevokeGrant(ctx context.Context, p identity.Principal, id string, r GrantRevocation) (Grant, error) {
	var g Grant
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if g, err = s.loadGrant(ctx, tx, id); err != nil {
			return err
		}
		switch {
		case !canRead(p, g.Team):
			return errf(KindNotFound, "grant %q not found", id)
		case !p.Approver && !p.TeamAdminOf(g.Team):
			return errf(KindForbidden, "only IT-Security and the Team's Team Admins may revoke Grants")
		}
		if g.Status != GrantApproved && g.Status != GrantExpired {
			return errf(KindConflict, "grant is %s and cannot be revoked", g.Status)
		}
		now := s.clock.Now().UTC()
		g.Status, g.RevokedAt = GrantRevoked, &now
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET status = ?, revoked_at = ? WHERE id = ?`, g.Status, unix(now), g.ID); err != nil {
			return err
		}
		accounts, err := idsWhere(ctx, tx, `SELECT id FROM acme_accounts WHERE grant_id = ? AND status != ?`, g.ID, AccountDeactivated)
		if err != nil {
			return err
		}
		for _, id := range accounts {
			if _, err := tx.ExecContext(ctx, `UPDATE acme_accounts SET status = ? WHERE id = ?`, AccountDeactivated, id); err != nil {
				return err
			}
			if err := s.audit.Append(ctx, tx, userActor(p), "acme_account.deactivated", "grant:"+g.ID, map[string]string{"accountId": id, "cause": "grant revoked"}); err != nil {
				return err
			}
		}
		if r.RevokeCertificates {
			if err := s.revokeAll(ctx, tx, userActor(p), "grant revoked", `grant_id = ?`, g.ID); err != nil {
				return err
			}
		}
		return s.audit.Append(ctx, tx, userActor(p), "grant.revoked", "grant:"+g.ID, r)
	})
	return g, err
}

// GrantActivity returns a page of the audit events about a Grant and its Certificates, newest first.
func (s *Service) GrantActivity(ctx context.Context, p identity.Principal, id string, page paging.Request) (paging.Page[audit.Event], error) {
	if _, err := s.GetGrant(ctx, p, id); err != nil {
		return paging.Page[audit.Event]{}, err
	}
	return s.audit.List(ctx, page, `subject = ? OR subject IN (SELECT 'certificate:' || serial FROM certificates WHERE grant_id = ?)`, "grant:"+id, id)
}

// revokeAll revokes the unrevoked Certificates matching cond for cessation of operation.
func (s *Service) revokeAll(ctx context.Context, tx store.DBTX, actor, cause, cond string, args ...any) error {
	serials, err := idsWhere(ctx, tx, `SELECT serial FROM certificates WHERE revoked_at IS NULL AND `+cond, args...)
	if err != nil {
		return err
	}
	for _, serial := range serials {
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET revoked_at = ?, reason = ? WHERE serial = ?`,
			unix(s.clock.Now()), reasonCessationOfOperation, serial); err != nil {
			return err
		}
		if err := s.audit.Append(ctx, tx, actor, "certificate.revoked", "certificate:"+serial, map[string]any{"reason": reasonCessationOfOperation, "cause": cause}); err != nil {
			return err
		}
	}
	return nil
}

func idsWhere(ctx context.Context, tx store.DBTX, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ---- EAB Tokens and ACME Accounts ----

type EABToken struct {
	KeyID     string    `json:"keyId"`
	HMACKey   string    `json:"hmacKey"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Service) CreateEABToken(ctx context.Context, p identity.Principal, grantID string) (EABToken, error) {
	var tok EABToken
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		g, err := s.loadGrant(ctx, tx, grantID)
		if err != nil {
			return err
		}
		if !p.MemberOf(g.Team) {
			return errf(KindForbidden, "you are not a member of team %q", g.Team)
		}
		if !g.active() {
			return errf(KindConflict, "grant is %s, not approved", g.Status)
		}
		key := make([]byte, 32)
		rand.Read(key)
		tok = EABToken{KeyID: newID("eab_"), HMACKey: base64.RawURLEncoding.EncodeToString(key), ExpiresAt: s.clock.Now().Add(s.eabTTL).UTC()}
		if _, err := tx.ExecContext(ctx, `INSERT INTO eab_tokens (key_id, grant_id, hmac_sealed, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			tok.KeyID, g.ID, s.sealer.Seal(key, sealEAB), unix(tok.ExpiresAt), p.Subject, unix(s.clock.Now())); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "eab_token.created", "grant:"+g.ID, map[string]any{"keyId": tok.KeyID, "expiresAt": tok.ExpiresAt})
	})
	return tok, err
}

// OutstandingEABToken is an EAB Token that can still be redeemed. Its HMAC key is never shown again.
type OutstandingEABToken struct {
	KeyID     string    `json:"keyId"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

const outstandingEAB = `used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`

// OutstandingEABTokens lists the Grant's unused, unexpired and unrevoked EAB Tokens, newest first.
func (s *Service) OutstandingEABTokens(ctx context.Context, p identity.Principal, grantID string) ([]OutstandingEABToken, error) {
	if _, err := s.GetGrant(ctx, p, grantID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT key_id, created_by, created_at, expires_at FROM eab_tokens
		WHERE grant_id = ? AND `+outstandingEAB+` ORDER BY created_at DESC, rowid DESC`, grantID, unix(s.clock.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []OutstandingEABToken{}
	for rows.Next() {
		var t OutstandingEABToken
		var created, expires int64
		if err := rows.Scan(&t.KeyID, &t.CreatedBy, &created, &expires); err != nil {
			return nil, err
		}
		t.CreatedAt, t.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, expires).UTC()
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// RevokeEABToken makes an outstanding EAB Token unusable, e.g. after it was lost or leaked.
func (s *Service) RevokeEABToken(ctx context.Context, p identity.Principal, grantID, keyID, comment string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		g, err := s.loadGrant(ctx, tx, grantID)
		if err != nil {
			return err
		}
		switch {
		case !canRead(p, g.Team):
			return errf(KindNotFound, "grant %q not found", grantID)
		case !p.Approver && !p.MemberOf(g.Team) && !p.TeamAdminOf(g.Team):
			return errf(KindForbidden, "only IT-Security and the Team may revoke its EAB Tokens")
		}
		res, err := tx.ExecContext(ctx, `UPDATE eab_tokens SET revoked_at = ? WHERE key_id = ? AND grant_id = ? AND `+outstandingEAB,
			unix(s.clock.Now()), keyID, grantID, unix(s.clock.Now()))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM eab_tokens WHERE key_id = ? AND grant_id = ?)`, keyID, grantID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return errf(KindNotFound, "EAB token %q not found", keyID)
			}
			return errf(KindConflict, "EAB token %q is already used, expired or revoked", keyID)
		}
		return s.audit.Append(ctx, tx, userActor(p), "eab_token.revoked", "grant:"+g.ID, map[string]string{"keyId": keyID, "comment": comment})
	})
}

type Account struct {
	ID      string `json:"id"`
	GrantID string `json:"grantId"`
	Status  string `json:"status"`
	JWK     string `json:"-"`
}

// RedeemEABToken creates an ACME Account bound to the token's Grant. verify must check the
// EAB signature with the token's HMAC key. The token can be redeemed exactly once.
func (s *Service) RedeemEABToken(ctx context.Context, keyID, thumbprint, jwk string, contact []string, origin Origin, verify func(hmacKey []byte) error) (Account, error) {
	var acct Account
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var grantID string
		var sealed []byte
		var expires int64
		var used, revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT grant_id, hmac_sealed, expires_at, used_at, revoked_at FROM eab_tokens WHERE key_id = ?`, keyID).Scan(&grantID, &sealed, &expires, &used, &revoked)
		if err == sql.ErrNoRows {
			return errf(KindUnauthorized, "unknown EAB key id")
		}
		if err != nil {
			return err
		}
		now := s.clock.Now()
		if used.Valid {
			return errf(KindUnauthorized, "EAB token has already been used")
		}
		if revoked.Valid {
			return errf(KindUnauthorized, "EAB token has been revoked")
		}
		if !now.Before(time.Unix(0, expires)) {
			return errf(KindUnauthorized, "EAB token has expired")
		}
		key, err := s.sealer.Open(sealed, sealEAB)
		if err != nil {
			return err
		}
		if err := verify(key); err != nil {
			return errf(KindUnauthorized, "invalid external account binding: %v", err)
		}
		g, err := s.loadGrant(ctx, tx, grantID)
		if err != nil {
			return err
		}
		if !g.active() {
			return errf(KindUnauthorized, "grant is %s", g.Status)
		}
		acct = Account{ID: newID("acc_"), GrantID: g.ID, Status: AccountValid, JWK: jwk}
		if contact == nil {
			contact = []string{}
		}
		contactJSON, _ := json.Marshal(contact)
		if _, err := tx.ExecContext(ctx, `INSERT INTO acme_accounts (id, thumbprint, jwk, grant_id, status, created_at, eab_key_id, contact, last_seen_at, last_ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			acct.ID, thumbprint, jwk, acct.GrantID, acct.Status, unix(now), keyID, string(contactJSON), unix(now), origin.IP, origin.UserAgent); err != nil {
			return err
		}
		if res, err := tx.ExecContext(ctx, `UPDATE eab_tokens SET used_at = ? WHERE key_id = ? AND used_at IS NULL`, unix(now), keyID); err != nil {
			return err
		} else if n, _ := res.RowsAffected(); n != 1 {
			return errf(KindUnauthorized, "EAB token already used")
		}
		return s.audit.Append(ctx, tx, accountActor(acct.ID), "acme_account.registered", "grant:"+g.ID, map[string]string{"eabKeyId": keyID, "thumbprint": thumbprint})
	})
	return acct, err
}

func (s *Service) accountWhere(ctx context.Context, db store.DBTX, col, val string) (Account, error) {
	var a Account
	err := db.QueryRowContext(ctx, `SELECT id, grant_id, status, jwk FROM acme_accounts WHERE `+col+` = ?`, val).Scan(&a.ID, &a.GrantID, &a.Status, &a.JWK)
	if err == sql.ErrNoRows {
		return a, errf(KindNotFound, "account not found")
	}
	return a, err
}

func (s *Service) AccountByThumbprint(ctx context.Context, thumbprint string) (Account, error) {
	return s.accountWhere(ctx, s.db, "thumbprint", thumbprint)
}

func (s *Service) AccountByID(ctx context.Context, id string) (Account, error) {
	return s.accountWhere(ctx, s.db, "id", id)
}

func (s *Service) DeactivateAccount(ctx context.Context, id string) (Account, error) {
	var a Account
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if a, err = s.accountWhere(ctx, tx, "id", id); err != nil {
			return err
		}
		a.Status = AccountDeactivated
		if _, err := tx.ExecContext(ctx, `UPDATE acme_accounts SET status = ? WHERE id = ?`, a.Status, a.ID); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, accountActor(a.ID), "acme_account.deactivated", "grant:"+a.GrantID, nil)
	})
	return a, err
}

// ChangeAccountKey rolls the account over to a new key (ACME keyChange).
func (s *Service) ChangeAccountKey(ctx context.Context, id, thumbprint, jwk string) (Account, error) {
	var a Account
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if a, err = s.accountWhere(ctx, tx, "id", id); err != nil {
			return err
		}
		if _, err := s.accountWhere(ctx, tx, "thumbprint", thumbprint); err == nil {
			return errf(KindConflict, "new key is already in use by an account")
		}
		a.JWK = jwk
		if _, err := tx.ExecContext(ctx, `UPDATE acme_accounts SET thumbprint = ?, jwk = ? WHERE id = ?`, thumbprint, jwk, a.ID); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, accountActor(a.ID), "acme_account.key_changed", "grant:"+a.GrantID, map[string]string{"thumbprint": thumbprint})
	})
	return a, err
}

// ---- Issuance ----

// authorize checks that the account may obtain a Certificate for names under its Grant.
func (s *Service) authorize(ctx context.Context, db store.DBTX, accountID string, names []string) (Grant, policy.Profile, []string, error) {
	acct, err := s.accountWhere(ctx, db, "id", accountID)
	if err != nil {
		return Grant{}, policy.Profile{}, nil, err
	}
	if acct.Status != AccountValid {
		return Grant{}, policy.Profile{}, nil, errf(KindUnauthorized, "account is %s", acct.Status)
	}
	g, err := s.loadGrant(ctx, db, acct.GrantID)
	if err != nil {
		return g, policy.Profile{}, nil, err
	}
	if !g.active() {
		return g, policy.Profile{}, nil, errf(KindUnauthorized, "grant %s is %s", g.ID, g.Status)
	}
	zones, err := loadZones(ctx, db)
	if err != nil {
		return g, policy.Profile{}, nil, err
	}
	if len(names) == 0 {
		return g, policy.Profile{}, nil, errf(KindRejectedIdentifier, "no identifiers requested")
	}
	var out []string
	for _, raw := range names {
		n, err := policy.NormalizeName(raw)
		if err != nil {
			return g, policy.Profile{}, nil, errf(KindRejectedIdentifier, "%v", err)
		}
		if !policy.Covers(g.Names, n) {
			return g, policy.Profile{}, nil, errf(KindRejectedIdentifier, "%s is not covered by grant %s", n, g.ID)
		}
		if owner, ok := policy.ZoneOwner(zones, n); !ok || owner != g.Team {
			return g, policy.Profile{}, nil, errf(KindRejectedIdentifier, "%s is outside the Zones of team %q", n, g.Team)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	prof, err := loadProfile(ctx, db, g.Profile)
	return g, prof, out, err
}

// AuthorizeOrder validates an order's identifiers and returns them normalized.
func (s *Service) AuthorizeOrder(ctx context.Context, accountID string, names []string) ([]string, error) {
	g, _, out, err := s.authorize(ctx, s.db, accountID, names)
	return out, s.auditRejection(ctx, accountID, g.ID, names, err)
}

// auditRejection records a request the Machine's client must fix (names or CSR outside its Grant
// or Profile) as issuance.rejected, and returns err.
func (s *Service) auditRejection(ctx context.Context, accountID, grantID string, names []string, err error) error {
	if kind := KindOf(err); grantID == "" || (kind != KindRejectedIdentifier && kind != KindBadCSR) {
		return err
	}
	if aerr := s.inTx(ctx, func(tx *sql.Tx) error {
		return s.audit.Append(ctx, tx, accountActor(accountID), "issuance.rejected", "grant:"+grantID,
			map[string]any{"accountId": accountID, "names": names, "reason": err.Error()})
	}); aerr != nil {
		slog.Error("audit issuance.rejected", "account", accountID, "err", aerr)
	}
	return err
}

// Issue signs a certificate for the account. record runs inside the issuing transaction with the new
// serial (the ACME order claims itself there); if it fails, nothing is persisted or returned.
func (s *Service) Issue(ctx context.Context, accountID string, names []string, csrDER []byte, order Order, origin Origin, record func(tx store.DBTX, serial string) error) (*x509.Certificate, error) {
	var cert *x509.Certificate
	var grantID string
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		g, prof, names, err := s.authorize(ctx, tx, accountID, names)
		grantID = g.ID
		if err != nil {
			return err
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			return errf(KindBadCSR, "cannot parse CSR: %v", err)
		}
		if v := policy.EvaluateCSR(prof, csr, names); len(v) > 0 {
			return errf(KindBadCSR, "%s", strings.Join(v, "; "))
		}
		cn := g.CommonName
		if !slices.Contains(names, cn) {
			cn = names[0]
		}
		cert, err = s.ca.Issue(ca.IssueRequest{PublicKey: csr.PublicKey, Names: names, CommonName: cn, Organization: g.Organization, NotBefore: s.clock.Now().UTC().Truncate(time.Second), Lifetime: time.Duration(prof.CertificateLifetime), CRLURL: s.crlURL, IssuerURL: s.issuerURL})
		if err != nil {
			return err
		}
		prev, err := s.predecessor(ctx, tx, accountID, names)
		if err != nil {
			return err
		}
		namesJSON, _ := json.Marshal(names)
		serial := SerialString(cert.SerialNumber)
		if _, err := tx.ExecContext(ctx, `INSERT INTO certificates (serial, grant_id, account_id, names, not_before, not_after, der, order_id, order_created_at, issued_at, renewal_of, source_ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			serial, g.ID, accountID, string(namesJSON), unix(cert.NotBefore), unix(cert.NotAfter), cert.Raw,
			order.ID, unix(order.CreatedAt), unix(s.clock.Now()), prev, origin.IP, origin.UserAgent); err != nil {
			return err
		}
		if err := record(tx, serial); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, accountActor(accountID), "certificate.issued", "certificate:"+serial,
			map[string]any{"grantId": g.ID, "names": names, "notAfter": cert.NotAfter, "profile": prof.Name})
	})
	return cert, s.auditRejection(ctx, accountID, grantID, names, err)
}

func SerialString(n *big.Int) string { return fmt.Sprintf("%x", n) }

// ---- Certificates and revocation ----

const (
	reasonUnspecified          = 0
	reasonCessationOfOperation = 5
)

type Certificate struct {
	Serial    string     `json:"serial"`
	GrantID   string     `json:"grantId"`
	AccountID string     `json:"accountId"`
	Names     []string   `json:"names"`
	NotBefore time.Time  `json:"notBefore"`
	NotAfter  time.Time  `json:"notAfter"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Team      string     `json:"team,omitempty"`
	der       []byte
}

const certColumns = `serial, grant_id, account_id, names, not_before, not_after, der, revoked_at, reason`

func scanCert(row scanner) (Certificate, error) {
	var c Certificate
	var names string
	var nb, na int64
	var revoked sql.NullInt64
	var reason int
	if err := row.Scan(&c.Serial, &c.GrantID, &c.AccountID, &names, &nb, &na, &c.der, &revoked, &reason); err != nil {
		return c, err
	}
	if revoked.Valid {
		c.Reason = ReasonName(reason)
	}
	json.Unmarshal([]byte(names), &c.Names)
	c.NotBefore, c.NotAfter, c.RevokedAt = time.Unix(0, nb).UTC(), time.Unix(0, na).UTC(), fromUnix(revoked)
	return c, nil
}

func (s *Service) loadCert(ctx context.Context, db store.DBTX, serial string) (Certificate, error) {
	c, err := scanCert(db.QueryRowContext(ctx, `SELECT `+certColumns+` FROM certificates WHERE serial = ?`, strings.ToLower(serial)))
	if err == sql.ErrNoRows {
		return c, errf(KindNotFound, "certificate %q not found", serial)
	}
	return c, err
}

type CertificateFilter struct {
	Grant   string
	Machine string
	Team    string
}

// ListCertificates returns a page of the Certificates the principal may read, newest first.
func (s *Service) ListCertificates(ctx context.Context, p identity.Principal, f CertificateFilter, page paging.Request) (paging.Page[Certificate], error) {
	var w where
	w.readableTeams(p, "g.team")
	w.addIf(f.Grant, "c.grant_id = ?")
	w.addIf(f.Machine, "c.account_id = ?")
	w.addIf(f.Team, "g.team = ?")
	cond, args, tail := page.SQL("c.issued_at", "c.serial")
	w.add(cond, args...)
	rows, err := s.db.QueryContext(ctx, `SELECT `+prefixed("c.", certColumns)+`, c.issued_at, g.team FROM certificates c JOIN grants g ON g.id = c.grant_id`+w.String()+tail, w.args...)
	if err != nil {
		return paging.Page[Certificate]{}, err
	}
	defer rows.Close()
	var out []Certificate
	keys := map[string]int64{}
	for rows.Next() {
		var issued int64
		var team string
		c, err := scanCert(rowWith(rows, &issued, &team))
		if err != nil {
			return paging.Page[Certificate]{}, err
		}
		c.Team, keys[c.Serial] = team, issued
		out = append(out, c)
	}
	return paging.Finish(page, out, func(c Certificate) paging.Key { return paging.Key{K: keys[c.Serial], ID: c.Serial} }), rows.Err()
}

// prefixed qualifies each column in a comma-separated list with prefix.
func prefixed(prefix, columns string) string {
	cols := strings.Split(columns, ", ")
	for i, c := range cols {
		cols[i] = prefix + c
	}
	return strings.Join(cols, ", ")
}

// rowWith scans extra trailing columns after those a scan function reads.
func rowWith(row scanner, extra ...any) scanner {
	return scanFunc(func(dest ...any) error { return row.Scan(append(dest, extra...)...) })
}

type scanFunc func(dest ...any) error

func (f scanFunc) Scan(dest ...any) error { return f(dest...) }

// predecessor returns the account's latest Certificate for the same set of names, which a new issuance renews.
func (s *Service) predecessor(ctx context.Context, tx store.DBTX, accountID string, names []string) (string, error) {
	want := slices.Sorted(slices.Values(names))
	rows, err := tx.QueryContext(ctx, `SELECT serial, names FROM certificates WHERE account_id = ? ORDER BY issued_at DESC, not_before DESC`, accountID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var serial, namesJSON string
		if err := rows.Scan(&serial, &namesJSON); err != nil {
			return "", err
		}
		var got []string
		json.Unmarshal([]byte(namesJSON), &got)
		slices.Sort(got)
		if slices.Equal(got, want) {
			return serial, nil
		}
	}
	return "", rows.Err()
}

// CertificateChain returns the leaf and Issuing CA DER for a Certificate issued to the account.
func (s *Service) CertificateChain(ctx context.Context, accountID, serial string) ([][]byte, error) {
	c, err := s.loadCert(ctx, s.db, serial)
	if err != nil {
		return nil, err
	}
	if c.AccountID != accountID {
		return nil, errf(KindUnauthorized, "certificate belongs to another account")
	}
	return [][]byte{c.der, s.ca.Issuing.Raw}, nil
}

// CertificateRevocation carries an RFC 5280 reason name such as "keyCompromise"; empty means unspecified.
type CertificateRevocation struct {
	Reason string `json:"reason"`
}

// revocationReasons maps RFC 5280 CRLReason names to codes (7 is unused, 8 removeFromCRL is not a user choice).
var revocationReasons = map[string]int{
	"": 0, "unspecified": 0, "keyCompromise": 1, "cACompromise": 2, "affiliationChanged": 3,
	"superseded": 4, "cessationOfOperation": 5, "certificateHold": 6, "privilegeWithdrawn": 9, "aACompromise": 10,
}

// ReasonName returns the RFC 5280 CRLReason name of code.
func ReasonName(code int) string {
	for name, c := range revocationReasons {
		if c == code && name != "" {
			if code == 0 {
				return "unspecified"
			}
			return name
		}
	}
	return "unspecified"
}

func validReasonCode(code int) bool {
	for _, c := range revocationReasons {
		if c == code {
			return true
		}
	}
	return false
}

func (s *Service) RevokeCertificateAsUser(ctx context.Context, p identity.Principal, serial string, r CertificateRevocation) (Certificate, error) {
	code, ok := revocationReasons[r.Reason]
	if !ok {
		return Certificate{}, errf(KindInvalid, "unknown revocation reason %q", r.Reason)
	}
	return s.revokeCert(ctx, serial, code, userActor(p), func(_ store.DBTX, c Certificate, g Grant) error {
		if !p.Approver && !p.MemberOf(g.Team) {
			return errf(KindForbidden, "you may not revoke certificates of team %q", g.Team)
		}
		return nil
	})
}

func (s *Service) RevokeCertificateAsAccount(ctx context.Context, accountID string, certDER []byte, reason int) error {
	if !validReasonCode(reason) {
		return errf(KindInvalid, "unsupported revocation reason %d", reason)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return errf(KindInvalid, "cannot parse certificate")
	}
	_, err = s.revokeCert(ctx, SerialString(cert.SerialNumber), reason, accountActor(accountID), func(tx store.DBTX, c Certificate, g Grant) error {
		acct, err := s.accountWhere(ctx, tx, "id", accountID)
		if err != nil {
			return err
		}
		if acct.Status != AccountValid || acct.GrantID != c.GrantID {
			return errf(KindUnauthorized, "account may not revoke this certificate")
		}
		return nil
	})
	return err
}

func (s *Service) revokeCert(ctx context.Context, serial string, reason int, actor string, allowed func(store.DBTX, Certificate, Grant) error) (Certificate, error) {
	var c Certificate
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if c, err = s.loadCert(ctx, tx, serial); err != nil {
			return err
		}
		g, err := s.loadGrant(ctx, tx, c.GrantID)
		if err != nil {
			return err
		}
		if err := allowed(tx, c, g); err != nil {
			return err
		}
		if c.RevokedAt != nil {
			return errf(KindConflict, "certificate is already revoked")
		}
		now := s.clock.Now().UTC()
		c.RevokedAt, c.Reason = &now, ReasonName(reason)
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET revoked_at = ?, reason = ? WHERE serial = ?`, unix(now), reason, c.Serial); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, actor, "certificate.revoked", "certificate:"+c.Serial, map[string]int{"reason": reason})
	})
	return c, err
}

// CRL returns a freshly signed DER CRL listing every revoked, unexpired Certificate.
func (s *Service) CRL(ctx context.Context) ([]byte, error) {
	now := s.clock.Now()
	rows, err := s.db.QueryContext(ctx, `SELECT serial, revoked_at, reason FROM certificates WHERE revoked_at IS NOT NULL AND not_after > ?`, unix(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var revoked []ca.Revoked
	for rows.Next() {
		var serial string
		var at int64
		var reason int
		if err := rows.Scan(&serial, &at, &reason); err != nil {
			return nil, err
		}
		n, _ := new(big.Int).SetString(serial, 16)
		revoked = append(revoked, ca.Revoked{Serial: n, RevokedAt: time.Unix(0, at).UTC(), Reason: reason})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.ca.CRL(revoked, now)
}
