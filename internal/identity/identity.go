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
	Issuer          string
	ClientID        string
	GroupsClaim     string
	TeamGroupPrefix string
	ApproverGroups  []string
	AdminGroups     []string
	AuditorGroups   []string
}

// Principal is an authenticated user. Team membership is read live from the token.
type Principal struct {
	Subject  string
	Teams    []string
	Approver bool
	Admin    bool
	Auditor  bool
}

func (p Principal) MemberOf(team string) bool { return slices.Contains(p.Teams, team) }

var ErrUnauthenticated = errors.New("unauthenticated")

type Authenticator struct {
	verifier *oidc.IDTokenVerifier
	cfg      Config
}

func New(ctx context.Context, cfg Config, c clock.Clock) (*Authenticator, error) {
	provider, err := oidc.NewProvider(context.WithoutCancel(ctx), cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	return &Authenticator{verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, Now: c.Now}), cfg: cfg}, nil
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
	var groups []string
	if list, ok := claims[a.cfg.GroupsClaim].([]any); ok {
		for _, g := range list {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	p := Principal{Subject: tok.Subject}
	for _, g := range groups {
		if team, ok := strings.CutPrefix(g, a.cfg.TeamGroupPrefix); ok && a.cfg.TeamGroupPrefix != "" && team != "" {
			p.Teams = append(p.Teams, team)
		}
		p.Approver = p.Approver || slices.Contains(a.cfg.ApproverGroups, g)
		p.Admin = p.Admin || slices.Contains(a.cfg.AdminGroups, g)
		p.Auditor = p.Auditor || slices.Contains(a.cfg.AuditorGroups, g)
	}
	return p, nil
}
