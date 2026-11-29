package governance

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
)

// Triage holds the thresholds of the Approver's work queues, in days; zero means the default.
type Triage struct {
	StaleDays  int `yaml:"staleDays" json:"staleDays"`
	EndingDays int `yaml:"endingDays" json:"endingDays"`
	UnusedDays int `yaml:"unusedDays" json:"unusedDays"`
	IdleDays   int `yaml:"idleDays" json:"idleDays"`
}

// WithDefaults fills thresholds that are not set.
func (t Triage) WithDefaults() Triage {
	for _, f := range []struct {
		v   *int
		def int
	}{{&t.StaleDays, 3}, {&t.EndingDays, 30}, {&t.UnusedDays, 14}, {&t.IdleDays, 90}} {
		if *f.v <= 0 {
			*f.v = f.def
		}
	}
	return t
}

// Queues lists the Triage queue names in display order.
var Queues = []string{"pending", "stale", "ending", "wildcard", "unused", "idle", "active", "all"}

// queueCond returns the SQL condition on the grants table selecting a queue, with its arguments.
func (s *Service) queueCond(queue string) (string, []any, bool) {
	now := s.clock.Now()
	days := func(n int) int64 { return unix(now.Add(time.Duration(n) * 24 * time.Hour)) }
	t := s.live().Triage.WithDefaults()
	active := "(status = '" + GrantApproved + "' AND (expires_at IS NULL OR expires_at > ?))"
	switch queue {
	case "pending":
		return "status = '" + GrantPending + "'", nil, true
	case "stale":
		return "(status = '" + GrantPending + "' AND created_at <= ?)", []any{days(-t.StaleDays)}, true
	case "ending":
		return "(" + active + " AND expires_at <= ?)", []any{unix(now), days(t.EndingDays)}, true
	case "wildcard":
		return "(" + active + ` AND names LIKE '%"*.%')`, []any{unix(now)}, true
	case "unused":
		return "(" + active + " AND approved_at <= ? AND " + grantMachinesSQL + " = 0)", []any{unix(now), days(-t.UnusedDays)}, true
	case "idle":
		// Enrolled but silent; a Grant that never issued has been idle since its approval.
		return "(" + active + " AND " + grantMachinesSQL + " > 0 AND COALESCE(" + grantLastIssuedSQL + ", approved_at) <= ?)", []any{unix(now), days(-t.IdleDays)}, true
	case "active":
		return active, []any{unix(now)}, true
	case "all":
		return "1 = 1", nil, true
	}
	return "", nil, false
}

// addSearch matches q case-insensitively against a Grant's names, Team and ticket keys.
func (w *where) addSearch(q string) {
	q = strings.TrimSpace(q)
	if q == "" {
		return
	}
	like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
	// LIKE ignores case in SQLite but not in PostgreSQL; LOWER makes both match alike.
	like = strings.ToLower(like)
	w.add(`(LOWER(names) LIKE ? ESCAPE '\' OR LOWER(team) LIKE ? ESCAPE '\' OR LOWER(tickets) LIKE ? ESCAPE '\'
		OR EXISTS (SELECT 1 FROM teams t WHERE t.id = grants.team AND LOWER(t.display_name) LIKE ? ESCAPE '\'))`, like, like, like, like)
}

// GrantQueues are the sizes of the Triage queues with the thresholds that define them.
type GrantQueues struct {
	Counts     map[string]int `json:"counts"`
	Thresholds Triage         `json:"thresholds"`
}

// GrantQueueCounts counts the Grants the principal may read in each Triage queue.
func (s *Service) GrantQueueCounts(ctx context.Context, p identity.Principal) (GrantQueues, error) {
	var w where
	w.readableTeams(p, "team")
	var cols []string
	var args []any
	for _, q := range Queues {
		cond, a, _ := s.queueCond(q)
		cols = append(cols, "COALESCE(SUM(CASE WHEN "+cond+" THEN 1 ELSE 0 END), 0)")
		args = append(args, a...)
	}
	counts := make([]int, len(Queues))
	dest := make([]any, len(Queues))
	for i := range counts {
		dest[i] = &counts[i]
	}
	if err := s.db.QueryRowContext(ctx, `SELECT `+strings.Join(cols, ", ")+` FROM grants`+w.String(), append(args, w.args...)...).Scan(dest...); err != nil {
		return GrantQueues{}, err
	}
	out := GrantQueues{Counts: map[string]int{}, Thresholds: s.live().Triage.WithDefaults()}
	for i, q := range Queues {
		out.Counts[q] = counts[i]
	}
	return out, nil
}

// MaxBulk caps the number of Grants in one bulk action.
const MaxBulk = 500

// BulkAction applies one decision with a shared comment to several Grants.
type BulkAction struct {
	Action             string   `json:"action"` // approve, reject or revoke
	IDs                []string `json:"ids"`
	Comment            string   `json:"comment"`
	RevokeCertificates bool     `json:"revokeCertificates"`
}

type BulkResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// BulkGrants applies the action to every Grant that allows it, each in its own transaction with its
// own audit event, and reports per Grant whether it succeeded.
func (s *Service) BulkGrants(ctx context.Context, p identity.Principal, b BulkAction) ([]BulkResult, error) {
	if !p.Approver {
		return nil, errf(KindForbidden, "only IT-Security may decide on Grants in bulk")
	}
	var apply func(id string) error
	d := Decision{Comment: strings.TrimSpace(b.Comment)}
	switch b.Action {
	case "approve":
		apply = func(id string) error { _, err := s.ApproveGrant(ctx, p, id, d); return err }
	case "reject":
		apply = func(id string) error { _, err := s.RejectGrant(ctx, p, id, d); return err }
	case "revoke":
		r := GrantRevocation{RevokeCertificates: b.RevokeCertificates, Comment: d.Comment}
		apply = func(id string) error { _, err := s.RevokeGrant(ctx, p, id, r); return err }
	default:
		return nil, errf(KindInvalid, "unknown bulk action %q, want approve, reject or revoke", b.Action)
	}
	switch {
	case d.Comment == "":
		return nil, errf(KindInvalid, "a comment is required for bulk actions")
	case len(b.IDs) == 0 || len(b.IDs) > MaxBulk:
		return nil, errf(KindInvalid, "select between 1 and %d Grants", MaxBulk)
	}
	out := make([]BulkResult, 0, len(b.IDs))
	for _, id := range b.IDs {
		r := BulkResult{ID: id, OK: true}
		if err := apply(id); err != nil {
			r.OK, r.Error = false, err.Error()
			if KindOf(err) == 0 {
				slog.Error("bulk grant action", "action", b.Action, "grant", id, "err", err)
				r.Error = "internal error"
			}
		}
		out = append(out, r)
	}
	return out, nil
}
