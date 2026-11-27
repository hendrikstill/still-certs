package governance

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Team is registered in still-certs; who belongs to it is read live from the directory groups in
// each user's token (ADR 0004).
type Team struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	// MemberGroup and AdminGroup are exact values of the groups claim, e.g. an Entra ID object ID
	// or a Keycloak group path.
	MemberGroup string    `json:"memberGroup"`
	AdminGroup  string    `json:"adminGroup,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

var teamIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func canRegisterTeams(p identity.Principal) bool { return p.Approver || p.Admin }

// validate normalises the Team's fields and checks them; the id is checked only when checkID is set.
func (t *Team) validate(checkID bool) error {
	t.ID, t.DisplayName = strings.TrimSpace(t.ID), strings.TrimSpace(t.DisplayName)
	t.MemberGroup, t.AdminGroup = strings.TrimSpace(t.MemberGroup), strings.TrimSpace(t.AdminGroup)
	switch {
	case checkID && !teamIDPattern.MatchString(t.ID):
		return errf(KindInvalid, "team id %q must be lowercase letters, digits and dashes", t.ID)
	case t.DisplayName == "":
		return errf(KindInvalid, "display name is required")
	case t.MemberGroup == "":
		return errf(KindInvalid, "member group is required")
	case t.AdminGroup == t.MemberGroup:
		return errf(KindInvalid, "the Team Admin group must differ from the member group")
	}
	return nil
}

// groupsTaken fails when one of t's groups is already mapped to another Team.
func groupsTaken(teams []teamRow, t Team) error {
	for _, o := range teams {
		if o.ID == t.ID {
			continue
		}
		for _, g := range []string{t.MemberGroup, t.AdminGroup} {
			if g != "" && (g == o.MemberGroup || g == o.AdminGroup) {
				return errf(KindConflict, "group %q is already mapped to team %q", g, o.ID)
			}
		}
	}
	return nil
}

func (s *Service) RegisterTeam(ctx context.Context, p identity.Principal, t Team) (Team, error) {
	if !canRegisterTeams(p) {
		return t, errf(KindForbidden, "only IT-Security and Admins may register Teams")
	}
	if err := t.validate(true); err != nil {
		return t, err
	}
	t.CreatedAt = s.clock.Now().UTC()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		teams, err := loadTeams(ctx, tx)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(teams, func(o teamRow) bool { return o.ID == t.ID }) {
			return errf(KindConflict, "team %q already exists", t.ID)
		}
		if err := groupsTaken(teams, t); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO teams (id, display_name, member_group, admin_group, created_at) VALUES (?, ?, ?, ?, ?)`,
			t.ID, t.DisplayName, t.MemberGroup, t.AdminGroup, unix(t.CreatedAt)); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.registered", "team:"+t.ID, t)
	})
	return t, err
}

// UpdateTeam changes a Team's display name and group mapping, e.g. after a directory change.
func (s *Service) UpdateTeam(ctx context.Context, p identity.Principal, id string, t Team) (Team, error) {
	if !canRegisterTeams(p) {
		return t, errf(KindForbidden, "only IT-Security and Admins may change Teams")
	}
	t.ID = id
	if err := t.validate(false); err != nil {
		return t, err
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		teams, err := loadTeams(ctx, tx)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(teams, func(o teamRow) bool { return o.ID == id })
		switch {
		case i < 0:
			return errf(KindNotFound, "team %q not found", id)
		case teams[i].archived:
			return errf(KindConflict, "team %q is archived", id)
		}
		if err := groupsTaken(teams, t); err != nil {
			return err
		}
		t.CreatedAt = teams[i].CreatedAt
		if _, err := tx.ExecContext(ctx, `UPDATE teams SET display_name = ?, member_group = ?, admin_group = ? WHERE id = ?`,
			t.DisplayName, t.MemberGroup, t.AdminGroup, id); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.updated", "team:"+id, t)
	})
	return t, err
}

type teamRow struct {
	Team
	archived bool
}

func loadTeams(ctx context.Context, db store.DBTX) ([]teamRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, display_name, member_group, admin_group, created_at, archived_at FROM teams ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []teamRow
	for rows.Next() {
		var t teamRow
		var created int64
		var archived sql.NullInt64
		if err := rows.Scan(&t.ID, &t.DisplayName, &t.MemberGroup, &t.AdminGroup, &created, &archived); err != nil {
			return nil, err
		}
		t.CreatedAt, t.archived = time.Unix(0, created).UTC(), archived.Valid
		out = append(out, t)
	}
	return out, rows.Err()
}

// TeamsOf implements identity.Directory. A Team Admin is always also a member.
func (s *Service) TeamsOf(ctx context.Context, subject string, groups []string) (member, admin []string, err error) {
	teams, err := loadTeams(ctx, s.db)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range teams {
		if t.archived {
			continue
		}
		isAdmin := t.AdminGroup != "" && slices.Contains(groups, t.AdminGroup)
		if isAdmin {
			admin = append(admin, t.ID)
		}
		if isAdmin || slices.Contains(groups, t.MemberGroup) {
			member = append(member, t.ID)
		}
	}
	return member, admin, s.recordSignIn(ctx, subject, member)
}

// activeTeam fails unless id names a registered, unarchived Team.
func activeTeam(ctx context.Context, db store.DBTX, id string) error {
	var archived sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT archived_at FROM teams WHERE id = ?`, id).Scan(&archived)
	switch {
	case err == sql.ErrNoRows:
		return errf(KindInvalid, "team %q is not registered", id)
	case err != nil:
		return err
	case archived.Valid:
		return errf(KindInvalid, "team %q is archived", id)
	}
	return nil
}

// OrphanAfter is how long a Team may go without any member signing in before it is flagged.
const OrphanAfter = 90 * 24 * time.Hour

// signInRecordInterval limits how often a member's sign-in is written.
const signInRecordInterval = time.Hour

type MemberSeen struct {
	Subject    string    `json:"subject"`
	LastSeenAt time.Time `json:"lastSeenAt"`
}

// TeamView is a Team as shown to people.
type TeamView struct {
	Team
	DefaultNotificationAddresses []policy.NotificationAddress `json:"defaultNotificationAddresses"`
	Archived                     bool                         `json:"archived"`
	Orphaned                     bool                         `json:"orphaned"`
	LastMemberSeenAt             *time.Time                   `json:"lastMemberSeenAt,omitempty"`
	MembersSeen                  []MemberSeen                 `json:"membersSeen,omitempty"`
	// Webhook is only shown on a single Team; its secret never is.
	Webhook *TeamWebhook `json:"webhook,omitempty"`
}

func (s *Service) recordSignIn(ctx context.Context, subject string, teams []string) error {
	now := s.clock.Now()
	for _, t := range teams {
		_, err := s.db.ExecContext(ctx, `INSERT INTO team_members_seen (team, subject, last_seen_at) VALUES (?, ?, ?)
			ON CONFLICT (team, subject) DO UPDATE SET last_seen_at = excluded.last_seen_at
			WHERE excluded.last_seen_at - team_members_seen.last_seen_at >= ?`, t, subject, unix(now), int64(signInRecordInterval))
		if err != nil {
			return err
		}
	}
	return nil
}

const teamViewQuery = `SELECT t.id, t.display_name, t.member_group, t.admin_group, t.created_at, t.archived_at, t.default_addresses,
	(SELECT MAX(last_seen_at) FROM team_members_seen m WHERE m.team = t.id)
	FROM teams t`

func (s *Service) scanTeamView(row scanner) (TeamView, error) {
	var v TeamView
	var created int64
	var archived, seen sql.NullInt64
	var addrs string
	if err := row.Scan(&v.ID, &v.DisplayName, &v.MemberGroup, &v.AdminGroup, &created, &archived, &addrs, &seen); err != nil {
		return v, err
	}
	v.CreatedAt, v.Archived, v.LastMemberSeenAt = time.Unix(0, created).UTC(), archived.Valid, fromUnix(seen)
	v.DefaultNotificationAddresses = []policy.NotificationAddress{}
	json.Unmarshal([]byte(addrs), &v.DefaultNotificationAddresses)
	since := v.CreatedAt
	if v.LastMemberSeenAt != nil {
		since = *v.LastMemberSeenAt
	}
	v.Orphaned = !v.Archived && s.clock.Now().Sub(since) >= OrphanAfter
	return v, nil
}

// ListTeams returns the Teams the principal may read.
func (s *Service) ListTeams(ctx context.Context, p identity.Principal) ([]TeamView, error) {
	var out []TeamView
	rows, err := s.db.QueryContext(ctx, teamViewQuery+` ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		v, err := s.scanTeamView(rows)
		if err != nil {
			return nil, err
		}
		if canRead(p, v.ID) {
			out = append(out, v)
		}
	}
	return out, rows.Err()
}

// GetTeam returns a Team with the members who have signed in, most recent first.
func (s *Service) GetTeam(ctx context.Context, p identity.Principal, id string) (TeamView, error) {
	v, err := s.scanTeamView(s.db.QueryRowContext(ctx, teamViewQuery+` WHERE t.id = ?`, id))
	if err == sql.ErrNoRows || (err == nil && !canRead(p, id)) {
		return TeamView{}, errf(KindNotFound, "team %q not found", id)
	}
	if err != nil {
		return v, err
	}
	if w, err := loadTeamWebhook(ctx, s.db, id); err == nil {
		v.Webhook = &w
	} else if err != sql.ErrNoRows {
		return v, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT subject, last_seen_at FROM team_members_seen WHERE team = ? ORDER BY last_seen_at DESC, subject`, id)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	v.MembersSeen = []MemberSeen{}
	for rows.Next() {
		var m MemberSeen
		var at int64
		if err := rows.Scan(&m.Subject, &at); err != nil {
			return v, err
		}
		m.LastSeenAt = time.Unix(0, at).UTC()
		v.MembersSeen = append(v.MembersSeen, m)
	}
	return v, rows.Err()
}

// SetDefaultNotificationAddresses replaces the addresses that prefill new Grant requests of a Team.
// Existing Grants are not changed.
func (s *Service) SetDefaultNotificationAddresses(ctx context.Context, p identity.Principal, id string, addresses []policy.NotificationAddress) (TeamView, error) {
	if !canRead(p, id) {
		return TeamView{}, errf(KindNotFound, "team %q not found", id)
	}
	if !p.TeamAdminOf(id) && !p.Admin {
		return TeamView{}, errf(KindForbidden, "only the Team's Team Admins may change its default notification addresses")
	}
	addrs, err := policy.NormalizeAddresses(addresses, true)
	if err != nil {
		return TeamView{}, errf(KindInvalid, "%v", err)
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := activeTeam(ctx, tx, id); err != nil {
			return err
		}
		b, _ := json.Marshal(addrs)
		if _, err := tx.ExecContext(ctx, `UPDATE teams SET default_addresses = ? WHERE id = ?`, string(b), id); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.default_addresses_changed", "team:"+id, map[string]any{"addresses": addrs})
	})
	if err != nil {
		return TeamView{}, err
	}
	return s.GetTeam(ctx, p, id)
}

// ArchiveTeam retires a Team that owns no Zones and no pending or approved Grants.
func (s *Service) ArchiveTeam(ctx context.Context, p identity.Principal, id string) (TeamView, error) {
	if !canRegisterTeams(p) {
		return TeamView{}, errf(KindForbidden, "only IT-Security and Admins may archive Teams")
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := activeTeam(ctx, tx, id); err != nil {
			if KindOf(err) == KindInvalid {
				return errf(KindConflict, "%v", err)
			}
			return err
		}
		var zones, grants int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM zones WHERE team = ?), (SELECT COUNT(*) FROM grants WHERE team = ? AND status IN (?, ?) AND (expires_at IS NULL OR expires_at > ?))`,
			id, id, GrantPending, GrantApproved, unix(s.clock.Now())).Scan(&zones, &grants); err != nil {
			return err
		}
		if zones > 0 || grants > 0 {
			return errf(KindConflict, "team %q still owns %d Zones and %d pending or active Grants", id, zones, grants)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE teams SET archived_at = ? WHERE id = ?`, unix(s.clock.Now()), id); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.archived", "team:"+id, nil)
	})
	if err != nil {
		return TeamView{}, err
	}
	return s.GetTeam(ctx, p, id)
}
