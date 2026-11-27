package app_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"slices"
	"testing"
)

type certDetail struct {
	Serial             string   `json:"serial"`
	GrantID            string   `json:"grantId"`
	Status             string   `json:"status"`
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	Names              []string `json:"names"`
	KeyAlgorithm       string   `json:"keyAlgorithm"`
	SignatureAlgorithm string   `json:"signatureAlgorithm"`
	KeyUsages          []string `json:"keyUsages"`
	ExtKeyUsages       []string `json:"extKeyUsages"`
	SHA256             string   `json:"sha256"`
	CRLURLs            []string `json:"crlUrls"`
	IssuerURLs         []string `json:"issuerUrls"`
	Profile            string   `json:"profile"`
}

func TestCertificateDetailsDescribeWhatWasIssued(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	chain, err := obtain(t.Context(), e.enroll("shop", g.ID), ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	leaf := e.verify(chain, e.rootPool())
	serial := leaf.SerialNumber.Text(16)

	var d certDetail
	e.call(e.member("shop"), "GET", "/api/v1/certificates/"+serial, nil, http.StatusOK, &d)
	sum := sha256.Sum256(leaf.Raw)
	want := certDetail{
		Serial: serial, GrantID: g.ID, Status: "valid",
		Subject: "CN=www.shop.corp", Issuer: "CN=Test Corp Issuing CA",
		Names: []string{"www.shop.corp"}, KeyAlgorithm: "ECDSA P-256", SignatureAlgorithm: "ECDSA-SHA384", // Issuing CA is P-384
		KeyUsages: []string{"digitalSignature"}, ExtKeyUsages: []string{"serverAuth"},
		SHA256: hex.EncodeToString(sum[:]), CRLURLs: []string{e.url + "/crl"}, IssuerURLs: []string{e.url + "/ca/issuing.pem"},
		Profile: "web",
	}
	if !equalDetail(d, want) {
		t.Errorf("details\n got %+v\nwant %+v", d, want)
	}
	if !slices.Equal(leaf.IssuingCertificateURL, []string{e.url + "/ca/issuing.pem"}) {
		t.Errorf("AIA CA Issuers %v", leaf.IssuingCertificateURL)
	}
	e.call(e.member("other"), "GET", "/api/v1/certificates/"+serial, nil, http.StatusNotFound, nil)
}

func equalDetail(a, b certDetail) bool {
	return a.Serial == b.Serial && a.GrantID == b.GrantID && a.Status == b.Status && a.Subject == b.Subject &&
		a.Issuer == b.Issuer && slices.Equal(a.Names, b.Names) && a.KeyAlgorithm == b.KeyAlgorithm &&
		a.SignatureAlgorithm == b.SignatureAlgorithm && slices.Equal(a.KeyUsages, b.KeyUsages) &&
		slices.Equal(a.ExtKeyUsages, b.ExtKeyUsages) && a.SHA256 == b.SHA256 && slices.Equal(a.CRLURLs, b.CRLURLs) &&
		slices.Equal(a.IssuerURLs, b.IssuerURLs) && a.Profile == b.Profile
}

func TestCertificateDownloadsIncludeTheTrustChain(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	chain, err := obtain(t.Context(), e.enroll("shop", g.ID), ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	leaf := e.verify(chain, e.rootPool())
	issuing, root := e.issuingCA(), pemDecode(e.get("/ca/root.pem"))
	path := "/api/v1/certificates/" + leaf.SerialNumber.Text(16) + "/download?format="

	cases := map[string][][]byte{
		"pem":       {leaf.Raw},
		"fullchain": {leaf.Raw, issuing.Raw},
		"chain":     {issuing.Raw, root},
		"p7b":       {leaf.Raw, issuing.Raw, root},
	}
	for format, want := range cases {
		t.Run(format, func(t *testing.T) {
			body, disposition := e.download(t, e.member("shop"), path+format)
			got := pemCerts(body)
			if format == "p7b" {
				got = pkcs7Certs(t, body)
			}
			if len(got) != len(want) {
				t.Fatalf("%d certificates, want %d", len(got), len(want))
			}
			for i := range want {
				if !bytes.Equal(got[i], want[i]) {
					t.Errorf("certificate %d differs", i)
				}
			}
			if disposition == "" {
				t.Error("missing Content-Disposition")
			}
		})
	}
	e.call(e.member("shop"), "GET", path+"pfx", nil, http.StatusUnprocessableEntity, nil)
	e.call(e.member("other"), "GET", path+"pem", nil, http.StatusNotFound, nil)
}

func (e *env) download(t *testing.T, token, path string) ([]byte, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", path, res.StatusCode, b)
	}
	return b, res.Header.Get("Content-Disposition")
}

func pemCerts(b []byte) [][]byte {
	var out [][]byte
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil {
			return out
		}
		out = append(out, p.Bytes)
	}
}

// pkcs7Certs reads the certificates of a degenerate PKCS #7 SignedData (RFC 2315).
func pkcs7Certs(t *testing.T, der []byte) [][]byte {
	t.Helper()
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil || !ci.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		t.Fatalf("not a PKCS #7 SignedData: %v", err)
	}
	var sd struct {
		Version     int
		Digests     asn1.RawValue
		ContentInfo asn1.RawValue
		Certs       asn1.RawValue `asn1:"implicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for rest := sd.Certs.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParseCertificate(raw.FullBytes); err != nil {
			t.Fatal(err)
		}
		out = append(out, raw.FullBytes)
	}
	return out
}
