// Command devseed fills a local still-certs with example Profiles, Teams, Zones, Grants, Machines and
// Certificates. It needs devoidc for tokens. Development only.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"

	"golang.org/x/crypto/acme"
)

var (
	base   = flag.String("url", "https://127.0.0.1:9443", "still-certs externalURL")
	issuer = flag.String("oidc", "http://127.0.0.1:5556", "devoidc URL")
	caCert = flag.String("cacert", "deploy/local/data/devtls.pem", "extra certificate to trust (written by devtls); ignored if missing")
)

func trustDevTLS() {
	pem, err := os.ReadFile(*caCert)
	if err != nil {
		return
	}
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(pem)
	http.DefaultClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func token(sub, groups string) string {
	r, err := http.Get(*issuer + "/token?sub=" + sub + "&groups=" + url.QueryEscape(groups))
	if err != nil {
		log.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

var ivy, alice, bob, carol string

func call(tok, method, path string, body any) map[string]any {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, *base+path, rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		log.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	var out map[string]any
	json.Unmarshal(b, &out)
	return out
}

func grant(tok string, req map[string]any) string {
	return call(tok, "POST", "/api/v1/grants", req)["id"].(string)
}

func enroll(tok, grantID, contact, ua string) *acme.Client {
	t := call(tok, "POST", "/api/v1/grants/"+grantID+"/eab-tokens", nil)
	hk, _ := base64.RawURLEncoding.DecodeString(t["hmacKey"].(string))
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &acme.Client{Key: k, DirectoryURL: *base + "/acme/directory", UserAgent: ua}
	if _, err := c.Register(context.Background(), &acme.Account{Contact: []string{"mailto:" + contact}, ExternalAccountBinding: &acme.ExternalAccountBinding{KID: t["keyId"].(string), Key: hk}}, nil); err != nil {
		log.Fatal(err)
	}
	return c
}

func obtain(c *acme.Client, names ...string) *x509.Certificate {
	ctx := context.Background()
	var ids []acme.AuthzID
	for _, n := range names {
		ids = append(ids, acme.AuthzID{Type: "dns", Value: n})
	}
	o, err := c.AuthorizeOrder(ctx, ids)
	if err != nil {
		log.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, k)
	chain, _, err := c.CreateCertFromOrder(ctx, o, csr, true)
	if err != nil {
		log.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	return leaf
}

func main() {
	flag.Parse()
	trustDevTLS()
	ivy = token("ivy", "it-security")
	alice = token("alice", "still-certs-team-shop")
	bob = token("bob", "still-certs-team-blog")
	carol = token("carol", "still-certs-team-shop,still-certs-team-shop-admins,still-certs-team-blog")
	call(ivy, "POST", "/api/v1/profiles", map[string]any{
		"name": "web-server", "description": "Public-facing TLS endpoints behind the corporate load balancers.",
		"keyAlgorithms":       []map[string]any{{"algorithm": "ECDSA", "minBits": 256}, {"algorithm": "RSA", "minBits": 2048}},
		"certificateLifetime": "2160h", "grantLifetime": "8760h", "allowWildcards": false,
		"allowedSuffixes": []string{"example.corp"}, "organizations": []string{"Example Corp"},
	})
	call(ivy, "POST", "/api/v1/profiles", map[string]any{
		"name": "internal-service", "description": "Short-lived service-to-service certificates for internal APIs.",
		"keyAlgorithms":       []map[string]any{{"algorithm": "ECDSA", "minBits": 256}, {"algorithm": "Ed25519"}},
		"certificateLifetime": "720h", "grantLifetime": "2160h", "allowWildcards": true,
		"allowedSuffixes": []string{"svc.example.corp", "example.corp"},
	})
	call(ivy, "POST", "/api/v1/teams", map[string]any{"id": "shop", "displayName": "Shop", "memberGroup": "still-certs-team-shop", "adminGroup": "still-certs-team-shop-admins"})
	call(ivy, "POST", "/api/v1/teams", map[string]any{"id": "blog", "displayName": "Corporate Blog", "memberGroup": "still-certs-team-blog", "adminGroup": "still-certs-team-blog-admins"})
	call(ivy, "POST", "/api/v1/zones", map[string]any{"name": "shop.example.corp", "team": "shop"})
	call(ivy, "POST", "/api/v1/zones", map[string]any{"name": "blog.example.corp", "team": "blog"})
	call(ivy, "POST", "/api/v1/zones", map[string]any{"name": "shop.svc.example.corp", "team": "shop"})

	g1 := grant(alice, map[string]any{"team": "shop", "profile": "web-server",
		"names":      []string{"www.shop.example.corp", "shop.example.corp", "api.shop.example.corp"},
		"commonName": "www.shop.example.corp", "organization": "Example Corp",
		"notificationAddresses": []string{"shop-ops@example.corp", "alice@example.corp"},
		"tickets":               []string{"SEC-1042", "SHOP-311"},
		"justification":         "Storefront and public API for the 2025 relaunch."})
	call(ivy, "POST", "/api/v1/grants/"+g1+"/approve", map[string]any{"comment": "Approved per SEC-1042, names verified in shop zone."})

	g2 := grant(carol, map[string]any{"team": "shop", "profile": "internal-service",
		"names": []string{"*.shop.svc.example.corp"}, "notificationAddresses": []string{"shop-ops@example.corp"},
		"tickets": []string{"SEC-1077"}, "justification": "mTLS between checkout microservices."})
	call(ivy, "POST", "/api/v1/grants/"+g2+"/approve", map[string]any{"comment": "Wildcard limited to svc subzone."})

	grant(alice, map[string]any{"team": "shop", "profile": "web-server",
		"names": []string{"checkout.shop.example.corp"}, "organization": "Example Corp",
		"notificationAddresses": []string{"alice@example.corp"}, "tickets": []string{"SHOP-340"},
		"justification": "New checkout frontend, go-live next sprint."})

	g4 := grant(bob, map[string]any{"team": "blog", "profile": "web-server",
		"names": []string{"blog.example.corp", "www.blog.example.corp"}, "organization": "Example Corp",
		"notificationAddresses": []string{"blog-team@example.corp"}, "justification": "Corporate blog."})
	call(ivy, "POST", "/api/v1/grants/"+g4+"/approve", map[string]any{"comment": "ok"})

	g5 := grant(bob, map[string]any{"team": "blog", "profile": "internal-service",
		"names": []string{"*.blog.example.corp"}, "notificationAddresses": []string{"bob@example.corp"}, "justification": "Simplify config."})
	call(ivy, "POST", "/api/v1/grants/"+g5+"/reject", map[string]any{"comment": "Wildcard on the public zone is not acceptable. Request explicit names."})

	g6 := grant(carol, map[string]any{"team": "blog", "profile": "web-server",
		"names": []string{"legacy.blog.example.corp"}, "organization": "Example Corp",
		"notificationAddresses": []string{"blog-team@example.corp"}, "tickets": []string{"BLOG-88"}, "justification": "Legacy host until migration."})
	call(ivy, "POST", "/api/v1/grants/"+g6+"/approve", map[string]any{"comment": "Temporary."})

	m1 := enroll(alice, g1, "shop-ops@example.corp", "certbot/2.11.0")
	c1 := obtain(m1, "www.shop.example.corp", "shop.example.corp")
	obtain(m1, "www.shop.example.corp", "shop.example.corp")
	m2 := enroll(alice, g1, "shop-ops@example.corp", "lego/4.17.4")
	c3 := obtain(m2, "api.shop.example.corp")
	call(alice, "POST", fmt.Sprintf("/api/v1/certificates/%x/revoke", c3.SerialNumber), map[string]any{"reason": "keyCompromise"})
	obtain(m2, "api.shop.example.corp")
	_ = c1

	m3 := enroll(carol, g2, "shop-ops@example.corp", "cert-manager/v1.15.1")
	obtain(m3, "payments.shop.svc.example.corp")
	obtain(m3, "orders.shop.svc.example.corp")

	m4 := enroll(bob, g4, "blog-team@example.corp", "acme.sh/3.0.7")
	obtain(m4, "blog.example.corp", "www.blog.example.corp")

	m5 := enroll(carol, g6, "blog-team@example.corp", "certbot/2.9.0")
	obtain(m5, "legacy.blog.example.corp")
	call(ivy, "POST", "/api/v1/grants/"+g6+"/revoke", map[string]any{"revokeCertificates": true, "comment": "Host decommissioned (BLOG-91)."})
	fmt.Println("seeded: 2 Profiles, 2 Teams, 3 Zones, 6 Grants, 5 Machines")
}
