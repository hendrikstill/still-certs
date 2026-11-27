package governance

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/hendrikstill/still-certs/internal/ca"
	"github.com/hendrikstill/still-certs/internal/identity"
)

// CertificateDetail is everything a Team needs to verify what was issued.
type CertificateDetail struct {
	Certificate
	Status             string   `json:"status"` // valid, expired or revoked
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	KeyAlgorithm       string   `json:"keyAlgorithm"`
	SignatureAlgorithm string   `json:"signatureAlgorithm"`
	KeyUsages          []string `json:"keyUsages"`
	ExtKeyUsages       []string `json:"extKeyUsages"`
	SHA256             string   `json:"sha256"`
	CRLURLs            []string `json:"crlUrls"`
	IssuerURLs         []string `json:"issuerUrls"`
	Team               string   `json:"team"`
	Profile            string   `json:"profile"`
	Issuance           Issuance `json:"issuance"`
}

// Issuance records when, how and from where a Certificate was requested.
type Issuance struct {
	AccountID      string    `json:"accountId"`
	OrderID        string    `json:"orderId"`
	OrderCreatedAt time.Time `json:"orderCreatedAt"`
	IssuedAt       time.Time `json:"issuedAt"`
	RenewalOf      string    `json:"renewalOf,omitempty"`
	ReplacedBy     string    `json:"replacedBy,omitempty"`
	SourceIP       string    `json:"sourceIp"`
	UserAgent      string    `json:"userAgent"`
	AuthorizedBy   string    `json:"authorizedBy"` // the Approver of the Grant
}

// Order identifies the ACME order a Certificate is issued for.
type Order struct {
	ID        string
	CreatedAt time.Time
}

// Origin is where an ACME request came from: source address and User-Agent.
type Origin struct {
	IP        string
	UserAgent string
}

func (s *Service) issuance(ctx context.Context, c Certificate, g Grant) (Issuance, error) {
	is := Issuance{AccountID: c.AccountID, AuthorizedBy: g.DecidedBy}
	var orderAt, issuedAt int64
	err := s.db.QueryRowContext(ctx, `SELECT order_id, order_created_at, issued_at, renewal_of, source_ip, user_agent FROM certificates WHERE serial = ?`, c.Serial).
		Scan(&is.OrderID, &orderAt, &issuedAt, &is.RenewalOf, &is.SourceIP, &is.UserAgent)
	if err != nil {
		return is, err
	}
	is.OrderCreatedAt, is.IssuedAt = time.Unix(0, orderAt).UTC(), time.Unix(0, issuedAt).UTC()
	err = s.db.QueryRowContext(ctx, `SELECT serial FROM certificates WHERE renewal_of = ? LIMIT 1`, c.Serial).Scan(&is.ReplacedBy)
	if err == sql.ErrNoRows {
		err = nil
	}
	return is, err
}

// readCert loads a Certificate and its Grant if the principal may read the Grant's Team.
func (s *Service) readCert(ctx context.Context, p identity.Principal, serial string) (Certificate, Grant, error) {
	c, err := s.loadCert(ctx, s.db, serial)
	if err != nil {
		return c, Grant{}, err
	}
	g, err := s.loadGrant(ctx, s.db, c.GrantID)
	if err != nil {
		return c, g, err
	}
	if !canRead(p, g.Team) {
		return Certificate{}, Grant{}, errf(KindNotFound, "certificate %q not found", serial)
	}
	return c, g, nil
}

func (s *Service) GetCertificate(ctx context.Context, p identity.Principal, serial string) (CertificateDetail, error) {
	c, g, err := s.readCert(ctx, p, serial)
	if err != nil {
		return CertificateDetail{}, err
	}
	x, err := x509.ParseCertificate(c.der)
	if err != nil {
		return CertificateDetail{}, err
	}
	is, err := s.issuance(ctx, c, g)
	if err != nil {
		return CertificateDetail{}, err
	}
	sum := sha256.Sum256(x.Raw)
	status := "valid"
	switch {
	case c.RevokedAt != nil:
		status = "revoked"
	case !s.clock.Now().Before(c.NotAfter):
		status = "expired"
	}
	return CertificateDetail{
		Certificate: c, Status: status, Subject: x.Subject.String(), Issuer: x.Issuer.String(),
		KeyAlgorithm: keyAlgorithm(x.PublicKey), SignatureAlgorithm: x.SignatureAlgorithm.String(),
		KeyUsages: keyUsages(x.KeyUsage), ExtKeyUsages: extKeyUsages(x.ExtKeyUsage),
		SHA256: hex.EncodeToString(sum[:]), CRLURLs: x.CRLDistributionPoints, IssuerURLs: x.IssuingCertificateURL,
		Team: g.Team, Profile: g.Profile, Issuance: is,
	}, nil
}

// Download is a Certificate file ready to be served.
type Download struct {
	Filename    string
	ContentType string
	Body        []byte
}

// DownloadFormats: pem (leaf), fullchain (leaf + Issuing CA), chain (Issuing CA + Root CA), p7b (all, PKCS #7).
func (s *Service) DownloadCertificate(ctx context.Context, p identity.Principal, serial, format string) (Download, error) {
	c, _, err := s.readCert(ctx, p, serial)
	if err != nil {
		return Download{}, err
	}
	cas := [][]byte{s.ca.Issuing.Raw}
	if s.ca.Root != nil {
		cas = append(cas, s.ca.Root.Raw)
	}
	pemOf := func(ders ...[]byte) []byte {
		var out []byte
		for _, d := range ders {
			out = append(out, ca.CertPEM(d)...)
		}
		return out
	}
	const pemType = "application/x-pem-file"
	switch format {
	case "", "pem":
		return Download{c.Serial + ".pem", pemType, pemOf(c.der)}, nil
	case "fullchain":
		return Download{c.Serial + "-fullchain.pem", pemType, pemOf(c.der, s.ca.Issuing.Raw)}, nil
	case "chain":
		return Download{"ca-chain.pem", pemType, pemOf(cas...)}, nil
	case "p7b":
		b, err := ca.PKCS7(append([][]byte{c.der}, cas...))
		return Download{c.Serial + ".p7b", "application/x-pkcs7-certificates", b}, err
	}
	return Download{}, errf(KindInvalid, "unknown format %q (pem, fullchain, chain, p7b)", format)
}

func keyAlgorithm(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

func keyUsages(u x509.KeyUsage) []string {
	names := []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
	out := []string{}
	for i, n := range names {
		if u&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func extKeyUsages(us []x509.ExtKeyUsage) []string {
	out := []string{}
	for _, u := range us {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "clientAuth")
		default:
			out = append(out, fmt.Sprintf("%d", u))
		}
	}
	return out
}
