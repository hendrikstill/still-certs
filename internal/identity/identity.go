// Package identity authenticates users with OIDC and maps their groups to Teams and roles.
package identity

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/hendrikstill/still-certs/internal/clock"
)

type Config struct {
	Issuer         string
	ClientID       string
	GroupsClaim    string
	ApproverGroups []string
	AdminGroups    []string
	AuditorGroups  []string
}

// Directory maps the group values in a token to registered Teams.
type Directory interface {
	// TeamsOf returns the Teams whose member group or Team Admin group is among groups.
	TeamsOf(ctx context.Context, subject string, groups []string) (member, admin []string, err error)
	// SignedIn records an authenticated user, e.g. to keep notifying them between sign-ins.
	SignedIn(ctx context.Context, p Principal) error
}

// Principal is an authenticated user. Team membership is read live from the token.
type Principal struct {
	Subject string
	// Email is the verified e-mail address from the sign-in, if any.
	Email string
	// Teams includes the Teams the user administers.
	Teams      []string
	AdminTeams []string
	Approver   bool
	Admin      bool
	Auditor    bool
}

func (p Principal) MemberOf(team string) bool    { return slices.Contains(p.Teams, team) }
func (p Principal) TeamAdminOf(team string) bool { return slices.Contains(p.AdminTeams, team) }

var ErrUnauthenticated = errors.New("unauthenticated")

// ErrGroupOverage means the identity provider left out the user's groups because there are too many.
var ErrGroupOverage = errors.New("your identity provider sent a group overage instead of your groups; " +
	"configure the Entra ID app registration to emit only groups assigned to the application")

type Authenticator struct {
	verifier *oidc.IDTokenVerifier
	cfg      Config
	dir      Directory
}

func New(ctx context.Context, cfg Config, c clock.Clock, dir Directory) (*Authenticator, error) {
	provider, err := oidc.NewProvider(context.WithoutCancel(ctx), cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	return &Authenticator{verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, Now: c.Now}), cfg: cfg, dir: dir}, nil
}

func (a *Authenticator) Authenticate(r *http.Request) (Principal, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	tok, err := a.verifier.Verify(r.Context(), raw)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	if names, ok := claims["_claim_names"].(map[string]any); ok && names[a.cfg.GroupsClaim] != nil {
		return Principal{}, ErrGroupOverage
	}
	var groups []string
	if list, ok := claims[a.cfg.GroupsClaim].([]any); ok {
		for _, g := range list {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	p := Principal{Subject: tok.Subject}
	if email, ok := claims["email"].(string); ok && claims["email_verified"] != false {
		p.Email = strings.ToLower(email)
	}
	if p.Teams, p.AdminTeams, err = a.dir.TeamsOf(r.Context(), p.Subject, groups); err != nil {
		return Principal{}, err
	}
	for _, g := range groups {
		p.Approver = p.Approver || slices.Contains(a.cfg.ApproverGroups, g)
		p.Admin = p.Admin || slices.Contains(a.cfg.AdminGroups, g)
		p.Auditor = p.Auditor || slices.Contains(a.cfg.AuditorGroups, g)
	}
	if err := a.dir.SignedIn(r.Context(), p); err != nil {
		return Principal{}, err
	}
	return p, nil
}
