package app_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hendrikstill/still-certs/internal/app"
)

// corporateCA plays the existing corporate root: it signs an Issuing CA for still-certs and writes it to disk.
func corporateCA(t *testing.T) (root *x509.Certificate, certFile, keyFile string) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Corp Root"},
		NotBefore: now, NotAfter: now.AddDate(20, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	root, _ = x509.ParseCertificate(rootDER)

	issKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Corp still-certs Issuing CA"},
		NotBefore: now, NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issDER, _ := x509.CreateCertificate(rand.Reader, issTmpl, root, &issKey.PublicKey, rootKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(issKey)

	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "issuing.pem"), filepath.Join(dir, "issuing-key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issDER}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return root, certFile, keyFile
}

func TestImportedIssuingCAChainsToCorporateRoot(t *testing.T) {
	root, certFile, keyFile := corporateCA(t)
	e := newEnv(t, func(c *app.Config) {
		c.CA = app.CAConfig{Mode: "import", IssuingCertFile: certFile, IssuingKeyFile: keyFile}
	})
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	pool := x509.NewCertPool()
	pool.AddCert(root)
	chain, err := obtain(t.Context(), e.enroll("shop", g.ID), ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	e.verify(chain, pool)
}

func TestGeneratedCAAndAccountsSurviveRestart(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	before := e.get("/ca/root.pem")
	c := e.enroll("shop", g.ID)
	key := c.Key

	e.restart()
	if after := e.get("/ca/root.pem"); string(after) != string(before) {
		t.Fatal("root certificate changed across restart")
	}
	c = e.acmeClient()
	c.Key = key // same account key, new process
	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatalf("existing account after restart: %v", err)
	}
	e.verify(chain, e.rootPool())
}
