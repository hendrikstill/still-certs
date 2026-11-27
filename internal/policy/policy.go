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
	return nil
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
