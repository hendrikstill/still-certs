package governance

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/store"
)

const (
	sealWebhookSecret = "team-webhook-secret"
	// WebhookSecretOverlap is how long the previous secret keeps signing after a rotation.
	WebhookSecretOverlap = 24 * time.Hour
)

// TeamWebhook is a Team's webhook. Secret is only set in the response that created or rotated it.
type TeamWebhook struct {
	URL                     string     `json:"url"`
	Categories              []string   `json:"categories"`
	CreatedAt               time.Time  `json:"createdAt"`
	RotatedAt               *time.Time `json:"rotatedAt,omitempty"`
	PreviousSecretExpiresAt *time.Time `json:"previousSecretExpiresAt,omitempty"`
	Secret                  string     `json:"secret,omitempty"`
}

// WebhookTarget is where and how to deliver to a webhook: the current secret first, then any still valid previous one.
type WebhookTarget struct {
	URL        string
	Categories []string
	Secrets    []string
}

func (s *Service) teamWebhookAdmin(p identity.Principal, team string) error {
	if !canRead(p, team) {
		return errf(KindNotFound, "team %q not found", team)
	}
	if !p.TeamAdminOf(team) && !p.Admin {
		return errf(KindForbidden, "only the Team's Team Admins may manage its webhook")
	}
	return nil
}

func normalizeWebhook(raw string, categories []string) (string, []string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", nil, errf(KindInvalid, "webhook URL must be an https:// URL")
	}
	var cats []string
	for _, c := range policy.Categories {
		if slices.Contains(categories, c) {
			cats = append(cats, c)
		}
	}
	for _, c := range categories {
		if !slices.Contains(policy.Categories, c) {
			return "", nil, errf(KindInvalid, "unknown notification category %q, use %v", c, policy.Categories)
		}
	}
	if len(cats) == 0 {
		return "", nil, errf(KindInvalid, "choose at least one notification category")
	}
	return u.String(), cats, nil
}

func newWebhookSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return "whsec_" + hex.EncodeToString(b)
}

// SetTeamWebhook creates the Team's webhook, returning its new secret once, or changes its URL and categories.
func (s *Service) SetTeamWebhook(ctx context.Context, p identity.Principal, team, rawURL string, categories []string) (TeamWebhook, error) {
	if err := s.teamWebhookAdmin(p, team); err != nil {
		return TeamWebhook{}, err
	}
	u, cats, err := normalizeWebhook(rawURL, categories)
	if err != nil {
		return TeamWebhook{}, err
	}
	var w TeamWebhook
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := activeTeam(ctx, tx, team); err != nil {
			return err
		}
		catsJSON, _ := json.Marshal(cats)
		existing, err := loadTeamWebhook(ctx, tx, team)
		switch {
		case err == sql.ErrNoRows:
			secret := newWebhookSecret()
			if _, err := tx.ExecContext(ctx, `INSERT INTO team_webhooks (team, url, categories, secret, created_at) VALUES (?, ?, ?, ?, ?)`,
				team, u, string(catsJSON), s.sealer.Seal([]byte(secret), sealWebhookSecret), unix(s.clock.Now())); err != nil {
				return err
			}
			w = TeamWebhook{URL: u, Categories: cats, CreatedAt: s.clock.Now().UTC(), Secret: secret}
		case err != nil:
			return err
		default:
			if _, err := tx.ExecContext(ctx, `UPDATE team_webhooks SET url = ?, categories = ? WHERE team = ?`, u, string(catsJSON), team); err != nil {
				return err
			}
			w = existing
			w.URL, w.Categories = u, cats
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.webhook_set", "team:"+team, map[string]any{"url": u, "categories": cats})
	})
	return w, err
}

// RotateTeamWebhookSecret issues a new secret; the previous one keeps signing for WebhookSecretOverlap.
func (s *Service) RotateTeamWebhookSecret(ctx context.Context, p identity.Principal, team string) (TeamWebhook, error) {
	if err := s.teamWebhookAdmin(p, team); err != nil {
		return TeamWebhook{}, err
	}
	var w TeamWebhook
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if w, err = loadTeamWebhook(ctx, tx, team); err == sql.ErrNoRows {
			return errf(KindNotFound, "team %q has no webhook", team)
		} else if err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		expires := now.Add(WebhookSecretOverlap)
		w.Secret, w.RotatedAt, w.PreviousSecretExpiresAt = newWebhookSecret(), &now, &expires
		if _, err := tx.ExecContext(ctx, `UPDATE team_webhooks SET previous_secret = secret, previous_expires_at = ?, secret = ?, rotated_at = ? WHERE team = ?`,
			unix(expires), s.sealer.Seal([]byte(w.Secret), sealWebhookSecret), unix(now), team); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.webhook_secret_rotated", "team:"+team, map[string]any{"previousSecretExpiresAt": expires})
	})
	return w, err
}

func (s *Service) RemoveTeamWebhook(ctx context.Context, p identity.Principal, team string) error {
	if err := s.teamWebhookAdmin(p, team); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM team_webhooks WHERE team = ?`, team)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(KindNotFound, "team %q has no webhook", team)
		}
		return s.audit.Append(ctx, tx, userActor(p), "team.webhook_removed", "team:"+team, nil)
	})
}

func loadTeamWebhook(ctx context.Context, db store.DBTX, team string) (TeamWebhook, error) {
	var w TeamWebhook
	var cats string
	var created int64
	var rotated, prevExpires sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT url, categories, created_at, rotated_at, previous_expires_at FROM team_webhooks WHERE team = ?`, team).
		Scan(&w.URL, &cats, &created, &rotated, &prevExpires)
	if err != nil {
		return w, err
	}
	json.Unmarshal([]byte(cats), &w.Categories)
	w.CreatedAt, w.RotatedAt, w.PreviousSecretExpiresAt = time.Unix(0, created).UTC(), fromUnix(rotated), fromUnix(prevExpires)
	return w, nil
}

// TeamWebhookTarget returns the Team's webhook with its valid secrets; ok is false if it has none.
func (s *Service) TeamWebhookTarget(ctx context.Context, db store.DBTX, team string) (t WebhookTarget, ok bool, err error) {
	var cats string
	var secret, previous []byte
	var prevExpires sql.NullInt64
	err = db.QueryRowContext(ctx, `SELECT url, categories, secret, previous_secret, previous_expires_at FROM team_webhooks WHERE team = ?`, team).
		Scan(&t.URL, &cats, &secret, &previous, &prevExpires)
	if err == sql.ErrNoRows {
		return t, false, nil
	}
	if err != nil {
		return t, false, err
	}
	json.Unmarshal([]byte(cats), &t.Categories)
	for i, sealed := range [][]byte{secret, previous} {
		if sealed == nil || (i == 1 && (!prevExpires.Valid || !s.clock.Now().Before(time.Unix(0, prevExpires.Int64)))) {
			continue
		}
		plain, err := s.sealer.Open(sealed, sealWebhookSecret)
		if err != nil {
			return t, false, err
		}
		t.Secrets = append(t.Secrets, string(plain))
	}
	return t, true, nil
}
