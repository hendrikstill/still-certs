package governance

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Rhythms of a Personal Subscription per Notification Category.
const (
	RhythmImmediate = "immediate"
	RhythmDaily     = "daily"
	RhythmWeekly    = "weekly"
	RhythmOff       = "off"
)

// SubscriptionPause is how long without sign-in until a Personal Subscription stops delivering.
// Mails rely on the roles of the last sign-in, so it bounds how long a removed member keeps receiving them.
const SubscriptionPause = 7 * 24 * time.Hour

var rhythms = []string{RhythmImmediate, RhythmDaily, RhythmWeekly, RhythmOff}

// Subscription is a user's Personal Subscription. Teams empty means every Team the user can read;
// TimeZone empty means the configured one.
type Subscription struct {
	Email      string            `json:"email"`
	Teams      []string          `json:"teams"`
	Categories map[string]string `json:"categories"`
	TimeZone   string            `json:"timeZone"`
	// Default is true while the user has not saved a subscription of their own.
	Default bool `json:"default"`
}

// Rhythm is how category is delivered.
func (s Subscription) Rhythm(category string) string {
	if r := s.Categories[category]; r != "" {
		return r
	}
	return RhythmOff
}

// defaultSubscription is an Approver's daily Digest with Security immediate; others get nothing by default.
func defaultSubscription(approver bool) Subscription {
	s := Subscription{Teams: []string{}, Categories: map[string]string{}, Default: true}
	for _, c := range policy.Categories {
		s.Categories[c] = RhythmOff
		if approver {
			s.Categories[c] = RhythmDaily
		}
	}
	if approver {
		s.Categories[policy.CategorySecurity] = RhythmImmediate
	}
	return s
}

// roles is what a sign-in told us about a user, kept to route notifications between sign-ins.
type roles struct {
	Teams    []string `json:"teams"`
	Approver bool     `json:"approver,omitempty"`
	Admin    bool     `json:"admin,omitempty"`
	Auditor  bool     `json:"auditor,omitempty"`
}

func (r roles) principal(subject string) identity.Principal {
	return identity.Principal{Subject: subject, Teams: r.Teams, Approver: r.Approver, Admin: r.Admin, Auditor: r.Auditor}
}

// SignedIn implements identity.Directory: it remembers the user's e-mail and roles, which also resumes a paused subscription.
func (s *Service) SignedIn(ctx context.Context, p identity.Principal) error {
	r, _ := json.Marshal(roles{Teams: p.Teams, Approver: p.Approver, Admin: p.Admin, Auditor: p.Auditor})
	_, err := s.db.ExecContext(ctx, `INSERT INTO users (subject, email, roles, last_seen_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (subject) DO UPDATE SET email = excluded.email, roles = excluded.roles, last_seen_at = excluded.last_seen_at
		WHERE users.email != excluded.email OR users.roles != excluded.roles OR excluded.last_seen_at - users.last_seen_at >= ?`,
		p.Subject, p.Email, string(r), unix(s.clock.Now()), int64(signInRecordInterval))
	return err
}

func (s *Service) MySubscription(ctx context.Context, p identity.Principal) (Subscription, error) {
	sub, err := loadSubscription(ctx, s.db, p.Subject, p.Approver)
	sub.Email = p.Email
	return sub, err
}

func loadSubscription(ctx context.Context, db store.DBTX, subject string, approver bool) (Subscription, error) {
	var teams, cats string
	sub := Subscription{}
	err := db.QueryRowContext(ctx, `SELECT teams, categories, time_zone FROM subscriptions WHERE subject = ?`, subject).Scan(&teams, &cats, &sub.TimeZone)
	if err == sql.ErrNoRows {
		return defaultSubscription(approver), nil
	}
	if err != nil {
		return sub, err
	}
	json.Unmarshal([]byte(teams), &sub.Teams)
	json.Unmarshal([]byte(cats), &sub.Categories)
	for _, c := range policy.Categories {
		sub.Categories[c] = sub.Rhythm(c)
	}
	return sub, nil
}

// SetMySubscription saves the user's Personal Subscription; categories left out are off.
func (s *Service) SetMySubscription(ctx context.Context, p identity.Principal, in Subscription) (Subscription, error) {
	if p.Email == "" {
		return Subscription{}, errf(KindInvalid, "your sign-in has no e-mail address, so there is nowhere to deliver to")
	}
	out := Subscription{Email: p.Email, Teams: []string{}, Categories: map[string]string{}, TimeZone: in.TimeZone}
	for c, r := range in.Categories {
		if !slices.Contains(policy.Categories, c) {
			return Subscription{}, errf(KindInvalid, "unknown notification category %q, use %v", c, policy.Categories)
		}
		if !slices.Contains(rhythms, r) {
			return Subscription{}, errf(KindInvalid, "category %s: unknown rhythm %q, use %v", c, r, rhythms)
		}
	}
	for _, c := range policy.Categories {
		out.Categories[c] = in.Rhythm(c)
	}
	if in.TimeZone != "" {
		if _, err := time.LoadLocation(in.TimeZone); err != nil {
			return Subscription{}, errf(KindInvalid, "unknown time zone %q, use an IANA name such as Europe/Berlin", in.TimeZone)
		}
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for _, t := range in.Teams {
			if !canRead(p, t) {
				return errf(KindInvalid, "you cannot read team %q", t)
			}
			if err := activeTeam(ctx, tx, t); err != nil {
				return err
			}
			if !slices.Contains(out.Teams, t) {
				out.Teams = append(out.Teams, t)
			}
		}
		teams, _ := json.Marshal(out.Teams)
		cats, _ := json.Marshal(out.Categories)
		if _, err := tx.ExecContext(ctx, `INSERT INTO subscriptions (subject, teams, categories, time_zone, updated_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (subject) DO UPDATE SET teams = excluded.teams, categories = excluded.categories, time_zone = excluded.time_zone, updated_at = excluded.updated_at`,
			p.Subject, string(teams), string(cats), out.TimeZone, unix(s.clock.Now())); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "subscription.changed", "user:"+p.Subject, map[string]any{"teams": out.Teams, "categories": out.Categories, "timeZone": out.TimeZone})
	})
	return out, err
}

// Subscriber is a user whose Personal Subscription is active.
type Subscriber struct {
	Subject, Email string
	Approver       bool
	Subscription
	principal identity.Principal
}

// Rhythm is how the subscriber receives category for team: off unless they can read the Team and chose it.
func (s Subscriber) RhythmFor(team, category string) string {
	if !canRead(s.principal, team) || (len(s.Teams) > 0 && !slices.Contains(s.Teams, team)) {
		return RhythmOff
	}
	return s.Rhythm(category)
}

// Subscribers returns the users with an e-mail address who signed in within SubscriptionPause.
func Subscribers(ctx context.Context, db store.DBTX, now time.Time) ([]Subscriber, error) {
	rows, err := db.QueryContext(ctx, `SELECT subject, email, roles FROM users WHERE email != '' AND last_seen_at > ? ORDER BY subject`, unix(now.Add(-SubscriptionPause)))
	if err != nil {
		return nil, err
	}
	var out []Subscriber
	for rows.Next() {
		var sub Subscriber
		var r string
		var rs roles
		if err := rows.Scan(&sub.Subject, &sub.Email, &r); err != nil {
			rows.Close()
			return nil, err
		}
		json.Unmarshal([]byte(r), &rs)
		sub.principal, sub.Approver = rs.principal(sub.Subject), rs.Approver
		out = append(out, sub)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Subscription, err = loadSubscription(ctx, db, out[i].Subject, out[i].Approver); err != nil {
			return nil, err
		}
	}
	return out, nil
}
