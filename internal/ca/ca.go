// Package ca implements the Internal CA: the Root CA / Issuing CA hierarchy, signing and CRLs.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// CA signs Certificates with the Issuing CA. The signer is an interface so an HSM can replace the software key.
type CA struct {
	Issuing *x509.Certificate
	Root    *x509.Certificate
	signer  crypto.Signer
}

func New(issuing *x509.Certificate, signer crypto.Signer, root *x509.Certificate) (*CA, error) {
	if !issuing.IsCA {
		return nil, errors.New("issuing certificate is not a CA")
	}
	if !publicKeysEqual(issuing.PublicKey, signer.Public()) {
		return nil, errors.New("issuing key does not match issuing certificate")
	}
	if root != nil {
		if err := issuing.CheckSignatureFrom(root); err != nil {
			return nil, fmt.Errorf("issuing certificate not signed by root: %w", err)
		}
	}
	return &CA{Issuing: issuing, Root: root, signer: signer}, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	k, ok := a.(eq)
	return ok && k.Equal(b)
}

// Hierarchy is a freshly generated Root CA and Issuing CA.
type Hierarchy struct {
	Root       *x509.Certificate
	RootKey    crypto.Signer
	Issuing    *x509.Certificate
	IssuingKey crypto.Signer
}

func Generate(commonName string, now time.Time) (*Hierarchy, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: commonName + " Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	root, _ := x509.ParseCertificate(rootDER)

	issKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	issTmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: commonName + " Issuing CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	issDER, err := x509.CreateCertificate(rand.Reader, issTmpl, root, issKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	iss, _ := x509.ParseCertificate(issDER)
	return &Hierarchy{Root: root, RootKey: rootKey, Issuing: iss, IssuingKey: issKey}, nil
}

// IssueRequest is a policy-approved request for a server Certificate.
type IssueRequest struct {
	PublicKey    crypto.PublicKey
	Names        []string
	CommonName   string
	Organization string
	NotBefore    time.Time
	Lifetime     time.Duration
	CRLURL       string
	IssuerURL    string
}

func (c *CA) Issue(req IssueRequest) (*x509.Certificate, error) {
	usage := x509.KeyUsageDigitalSignature
	if _, ok := req.PublicKey.(*rsa.PublicKey); ok {
		usage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               subject(req),
		DNSNames:              req.Names,
		NotBefore:             req.NotBefore,
		NotAfter:              req.NotBefore.Add(req.Lifetime),
		KeyUsage:              usage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		CRLDistributionPoints: []string{req.CRLURL},
		IssuingCertificateURL: []string{req.IssuerURL},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Issuing, req.PublicKey, c.signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func subject(req IssueRequest) pkix.Name {
	n := pkix.Name{CommonName: req.CommonName}
	if n.CommonName == "" {
		n.CommonName = req.Names[0]
	}
	if req.Organization != "" {
		n.Organization = []string{req.Organization}
	}
	return n
}

type Revoked struct {
	Serial    *big.Int
	RevokedAt time.Time
	Reason    int
}

func (c *CA) CRL(revoked []Revoked, now time.Time) ([]byte, error) {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: r.Serial, RevocationTime: r.RevokedAt, ReasonCode: r.Reason})
	}
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now,
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, c.Issuing, c.signer)
}

func randomSerial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return s.Add(s, big.NewInt(1))
}

// PKCS7 encodes certs as a degenerate, certificates-only PKCS #7 SignedData (RFC 2315, ".p7b").
func PKCS7(certs [][]byte) ([]byte, error) {
	var raw []byte
	for _, c := range certs {
		raw = append(raw, c...)
	}
	type contentInfo struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	signedData, err := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      contentInfo
		Certificates     asn1.RawValue
		SignerInfos      asn1.RawValue
	}{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
		ContentInfo:      contentInfo{Type: oidPKCS7Data},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: raw},
		SignerInfos:      asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidPKCS7SignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData}})
}

var (
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

func CertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func KeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	return x509.ParseCertificate(p.Bytes)
}

func ParseKeyPEM(b []byte) (crypto.Signer, error) {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("no PEM key found")
	}
	var key any
	var err error
	switch p.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(p.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(p.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(p.Bytes)
	}
	if err != nil {
		return nil, err
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported key type")
	}
	return s, nil
}
