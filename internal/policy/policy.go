// Package policy holds the pure rules of still-certs: name syntax, Zone ownership,
// Grant coverage and Certificate Profile evaluation.
package policy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	DefaultCertificateLifetime = 30 * 24 * time.Hour
	DefaultGrantLifetime       = 365 * 24 * time.Hour
)

// Duration marshals as a Go duration string such as "720h".
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

type KeyRule struct {
	Algorithm string `json:"algorithm"` // ECDSA, RSA or Ed25519
	MinBits   int    `json:"minBits"`
}

// Profile is a Certificate Profile defined by IT-Security.
type Profile struct {
	Name                string    `json:"name"`
	KeyAlgorithms       []KeyRule `json:"keyAlgorithms"`
	CertificateLifetime Duration  `json:"certificateLifetime"`
	GrantLifetime       Duration  `json:"grantLifetime"`
	AllowWildcards      bool      `json:"allowWildcards"`
	Description         string    `json:"description"`
	// AllowedSuffixes constrains Grant names to these domains; empty means no constraint beyond Zones.
	AllowedSuffixes []string `json:"allowedSuffixes"`
	// Organizations lists the Subject Organizations a Grant may choose; empty means no Organization.
	Organizations []string `json:"organizations"`
}

// Normalize applies defaults and validates the Profile.
func (p *Profile) Normalize() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return fmt.Errorf("profile name is required")
	}
	if len(p.KeyAlgorithms) == 0 {
		return fmt.Errorf("at least one key algorithm is required")
	}
	for _, r := range p.KeyAlgorithms {
		switch r.Algorithm {
		case "ECDSA", "RSA", "Ed25519":
		default:
			return fmt.Errorf("unsupported key algorithm %q", r.Algorithm)
		}
	}
	if p.CertificateLifetime == 0 {
		p.CertificateLifetime = Duration(DefaultCertificateLifetime)
	}
	if p.GrantLifetime == 0 {
		p.GrantLifetime = Duration(DefaultGrantLifetime)
	}
	if p.CertificateLifetime < 0 || p.GrantLifetime < 0 {
		return fmt.Errorf("lifetimes must be positive")
	}
	p.Description = strings.TrimSpace(p.Description)
	suffixes := []string{}
	for _, raw := range p.AllowedSuffixes {
		n, err := NormalizeName(raw)
		if err != nil || IsWildcard(n) {
			return fmt.Errorf("invalid allowed suffix %q", raw)
		}
		if !slices.Contains(suffixes, n) {
			suffixes = append(suffixes, n)
		}
	}
	p.AllowedSuffixes = suffixes
	orgs := []string{}
	for _, o := range p.Organizations {
		if o = strings.TrimSpace(o); o != "" && !slices.Contains(orgs, o) {
			orgs = append(orgs, o)
		}
	}
	p.Organizations = orgs
	return nil
}

// AllowsName reports whether name lies within the Profile's allowed suffixes.
func (p Profile) AllowsName(name string) bool {
	if len(p.AllowedSuffixes) == 0 {
		return true
	}
	n := strings.TrimPrefix(name, "*.")
	return slices.ContainsFunc(p.AllowedSuffixes, func(s string) bool { return n == s || strings.HasSuffix(n, "."+s) })
}

// Notification Categories, in display order. Security cannot be unsubscribed.
var Categories = []string{"decisions", "security", "warnings", "failures"}

const CategorySecurity = "security"

// NotificationAddress is an e-mail address and the Notification Categories it receives.
type NotificationAddress struct {
	Address    string   `json:"address"`
	Categories []string `json:"categories"`
}

// UnmarshalJSON also accepts a plain address string, meaning all categories.
func (a *NotificationAddress) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = NotificationAddress{Address: s, Categories: Categories}
		return nil
	}
	type plain NotificationAddress
	return json.Unmarshal(b, (*plain)(a))
}

// Receives reports whether the address subscribes to category.
func (a NotificationAddress) Receives(category string) bool {
	return slices.Contains(a.Categories, category)
}

// NormalizeAddresses lower-cases, de-duplicates and validates addresses, adds Security to every address
// and requires every category to reach at least one address. An empty list is allowed only if optional.
func NormalizeAddresses(raw []NotificationAddress, optional bool) ([]NotificationAddress, error) {
	out := []NotificationAddress{}
	for _, a := range raw {
		addr := strings.ToLower(strings.TrimSpace(a.Address))
		if addr == "" {
			continue
		}
		if m, err := mail.ParseAddress(addr); err != nil || m.Address != addr || !strings.Contains(addr[strings.IndexByte(addr, '@'):], ".") {
			return nil, fmt.Errorf("invalid e-mail address %q", addr)
		}
		for _, c := range a.Categories {
			if !slices.Contains(Categories, c) {
				return nil, fmt.Errorf("unknown notification category %q for %s, use %v", c, addr, Categories)
			}
		}
		if slices.ContainsFunc(out, func(o NotificationAddress) bool { return o.Address == addr }) {
			continue
		}
		cats := []string{}
		for _, c := range Categories {
			if c == CategorySecurity || slices.Contains(a.Categories, c) {
				cats = append(cats, c)
			}
		}
		out = append(out, NotificationAddress{Address: addr, Categories: cats})
	}
	if len(out) == 0 {
		if optional {
			return out, nil
		}
		return nil, fmt.Errorf("at least one notification e-mail address is required")
	}
	for _, c := range Categories {
		if !slices.ContainsFunc(out, func(a NotificationAddress) bool { return a.Receives(c) }) {
			return nil, fmt.Errorf("notification category %s must reach at least one address", c)
		}
	}
	return out, nil
}

// TicketSystem links Grants to an external ticket tracker such as Jira.
type TicketSystem struct {
	System      string `json:"system" yaml:"system"`
	URLTemplate string `json:"urlTemplate" yaml:"urlTemplate"` // e.g. https://jira.example.corp/browse/{key}
	KeyPattern  string `json:"keyPattern" yaml:"keyPattern"`
	Required    bool   `json:"required" yaml:"required"`
}

// Validate checks that the key pattern compiles.
func (t TicketSystem) Validate() error {
	_, err := regexp.Compile(t.KeyPattern)
	return err
}

// NormalizeKeys upper-cases, de-duplicates and validates ticket keys.
func (t TicketSystem) NormalizeKeys(raw []string) ([]string, error) {
	re, err := regexp.Compile(t.KeyPattern)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, k := range raw {
		k = strings.ToUpper(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		if strings.ContainsAny(k, " /?#") || !re.MatchString(k) {
			return nil, fmt.Errorf("invalid ticket key %q", k)
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if t.Required && len(out) == 0 {
		return nil, fmt.Errorf("a %s ticket is required", t.label())
	}
	return out, nil
}

func (t TicketSystem) label() string {
	if t.System == "" {
		return "change"
	}
	return t.System
}

// Link returns the deep link for key, or "" if no URL template is configured.
func (t TicketSystem) Link(key string) string {
	if t.URLTemplate == "" {
		return ""
	}
	return strings.ReplaceAll(t.URLTemplate, "{key}", key)
}

// NormalizeName lower-cases a DNS name and validates its syntax. A leading "*." label is allowed.
func NormalizeName(name string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	base := strings.TrimPrefix(n, "*.")
	if base == "" || len(n) > 253 {
		return "", fmt.Errorf("invalid DNS name %q", name)
	}
	for _, label := range strings.Split(base, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS name %q", name)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("invalid DNS name %q", name)
			}
		}
	}
	return n, nil
}

func IsWildcard(name string) bool { return strings.HasPrefix(name, "*.") }

// ZoneOwner returns the Team owning name: the Team of its most specific Zone. A wildcard has no
// owner if it would also match a Zone of another Team (a Zone exactly one label below its base).
func ZoneOwner(zones map[string]string, name string) (team string, ok bool) {
	n := strings.TrimPrefix(name, "*.")
	if IsWildcard(name) {
		team, ok = ZoneOwner(zones, n)
		for z, t := range zones {
			if t != team && strings.HasSuffix(z, "."+n) && !strings.Contains(strings.TrimSuffix(z, "."+n), ".") {
				return "", false
			}
		}
		return team, ok
	}
	for {
		if t, found := zones[n]; found {
			return t, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return "", false
		}
		n = n[i+1:]
	}
}

// Covers reports whether a Grant with grantNames covers name. A wildcard Grant name covers
// itself and any name exactly one label below it.
func Covers(grantNames []string, name string) bool {
	for _, g := range grantNames {
		if g == name {
			return true
		}
		if IsWildcard(g) && !IsWildcard(name) {
			suffix := g[1:] // ".shop.corp"
			if strings.HasSuffix(name, suffix) && !strings.Contains(strings.TrimSuffix(name, suffix), ".") {
				return true
			}
		}
	}
	return false
}

// EvaluateCSR returns the violations of csr against the Profile for an order with names.
func EvaluateCSR(p Profile, csr *x509.CertificateRequest, names []string) []string {
	var v []string
	if err := csr.CheckSignature(); err != nil {
		v = append(v, "CSR signature is invalid")
	}
	csrNames := slices.Clone(csr.DNSNames)
	if cn := strings.ToLower(csr.Subject.CommonName); cn != "" && !slices.Contains(csrNames, cn) {
		csrNames = append(csrNames, cn)
	}
	for i := range csrNames {
		csrNames[i] = strings.ToLower(csrNames[i])
	}
	slices.Sort(csrNames)
	want := slices.Sorted(slices.Values(names))
	if !slices.Equal(slices.Compact(csrNames), want) {
		v = append(v, fmt.Sprintf("CSR names %v do not match the order identifiers %v", csrNames, want))
	}
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		v = append(v, "CSR may only contain DNS names")
	}
	alg, bits := keyInfo(csr.PublicKey)
	if !slices.ContainsFunc(p.KeyAlgorithms, func(r KeyRule) bool { return r.Algorithm == alg && bits >= r.MinBits }) {
		v = append(v, fmt.Sprintf("key %s-%d is not allowed by profile %q", alg, bits, p.Name))
	}
	return v
}

func keyInfo(pub any) (string, int) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}
