package app_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/crypto/acme"

	"github.com/hendrikstill/still-certs/internal/app"
)

const (
	clientID      = "still-certs"
	approverGroup = "it-security"
	auditorGroup  = "auditors"
	adminGroup    = "still-certs-admins"
	teamPrefix    = "still-certs-team-"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakeOIDC is a minimal OIDC issuer that mints ID tokens for chosen users and groups.
type fakeOIDC struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	clock *fakeClock
}

func newFakeOIDC(t *testing.T, clock *fakeClock) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{key: key, clock: clock}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"jwks_uri":                              f.srv.URL + "/jwks",
			"authorization_endpoint":                f.srv.URL + "/auth",
			"token_endpoint":                        f.srv.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	return f
}

func (f *fakeOIDC) token(t *testing.T, subject string, groups ...string) string {
	t.Helper()
	return f.tokenWithClaims(t, subject, map[string]any{"groups": groups, "email": subject + "@example.corp"})
}

// tokenWithClaims mints an ID token for subject with additional claims.
func (f *fakeOIDC) tokenWithClaims(t *testing.T, subject string, extra map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.Now()
	claims := map[string]any{
		"iss": f.srv.URL,
		"aud": clientID,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type env struct {
	t     *testing.T
	url   string
	clock *fakeClock
	oidc  *fakeOIDC
	cfg   app.Config
	stop  func()
	teams map[string]bool
	mail  *fakeMailer
	hooks *hookReceiver
}

type envOption func(*app.Config)

func newEnv(t *testing.T, opts ...envOption) *env {
	t.Helper()
	clock := &fakeClock{now: time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)}
	oidc := newFakeOIDC(t, clock)
	dir := t.TempDir()
	kek := make([]byte, 32)
	rand.Read(kek)
	cfg := app.Config{
		DatabasePath:     filepath.Join(dir, "still-certs.db"),
		DatabaseURL:      testDatabaseURL(t),
		KeyEncryptionKey: kek,
		OIDC: app.OIDCConfig{
			Issuer:         oidc.srv.URL,
			ClientID:       clientID,
			GroupsClaim:    "groups",
			ApproverGroups: []string{approverGroup},
			AuditorGroups:  []string{auditorGroup},
			AdminGroups:    []string{adminGroup},
		},
		CA: app.CAConfig{
			Mode:       "generate",
			CommonName: "Test Corp",
			RootKeyOut: filepath.Join(dir, "root-key.pem"),
		},
		Notifications: app.NotificationConfig{PollInterval: 5 * time.Millisecond},
	}
	for _, o := range opts {
		o(&cfg)
	}
	e := &env{t: t, clock: clock, oidc: oidc, cfg: cfg, teams: map[string]bool{}, mail: &fakeMailer{}, hooks: newHookReceiver(t)}
	e.start()
	t.Cleanup(func() { e.stop() })
	return e
}

// start runs the binary's handler on a fresh port, as after a process restart.
func (e *env) start() {
	e.t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	e.url = "http://" + srv.Listener.Addr().String()
	e.cfg.ExternalURL = e.url
	opts := []app.Option{app.WithClock(e.clock), app.WithHTTPClient(e.hooks.srv.Client())}
	if e.mail != nil {
		opts = append(opts, app.WithMailer(e.mail))
	}
	a, err := app.New(e.t.Context(), e.cfg, opts...)
	if err != nil {
		e.t.Fatal(err)
	}
	srv.Config.Handler = a.Handler()
	srv.Start()
	e.stop = func() { srv.Close(); a.Close() }
}

// secondNode runs another instance on the same database and mailer, as in a multi-node deployment.
func (e *env) secondNode() {
	e.t.Helper()
	a, err := app.New(e.t.Context(), e.cfg, app.WithClock(e.clock), app.WithHTTPClient(e.hooks.srv.Client()), app.WithMailer(e.mail))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { a.Close() })
}

func (e *env) restart() {
	e.t.Helper()
	e.stop()
	e.start()
}

func (e *env) approver() string { return e.oidc.token(e.t, "ivy", approverGroup) }
func (e *env) auditor() string  { return e.oidc.token(e.t, "aldo", auditorGroup) }
func (e *env) admin() string    { return e.oidc.token(e.t, "adam", adminGroup) }
func (e *env) member(team string) string {
	return e.oidc.token(e.t, "alice-"+team, teamPrefix+team)
}
func (e *env) teamAdmin(team string) string {
	return e.oidc.token(e.t, "tess-"+team, teamPrefix+team+"-admins")
}

// team registers a Team whose members are in group still-certs-team-<id> and whose Team Admins
// are in still-certs-team-<id>-admins, unless it is already registered.
func (e *env) team(id string) {
	e.t.Helper()
	if e.teams[id] {
		return
	}
	e.call(e.approver(), "POST", "/api/v1/teams", map[string]string{
		"id": id, "displayName": "Team " + id, "memberGroup": teamPrefix + id, "adminGroup": teamPrefix + id + "-admins",
	}, http.StatusCreated, nil)
	e.teams[id] = true
}

// call performs a REST request, asserts the status and decodes the JSON response into out (if non-nil).
func (e *env) call(token, method, path string, body any, wantStatus int, out any) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != wantStatus {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.StatusCode, wantStatus, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %s: %v", method, path, raw, err)
		}
	}
}

func (e *env) get(path string) []byte {
	e.t.Helper()
	res, err := http.Get(e.url + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		e.t.Fatalf("GET %s: status %d", path, res.StatusCode)
	}
	b, _ := io.ReadAll(res.Body)
	return b
}

type profileReq struct {
	Name                string    `json:"name"`
	KeyAlgorithms       []keyRule `json:"keyAlgorithms"`
	CertificateLifetime string    `json:"certificateLifetime,omitempty"`
	GrantLifetime       string    `json:"grantLifetime,omitempty"`
	AllowWildcards      bool      `json:"allowWildcards"`
}

type keyRule struct {
	Algorithm string `json:"algorithm"`
	MinBits   int    `json:"minBits"`
}

type grant struct {
	ID        string    `json:"id"`
	Team      string    `json:"team"`
	Names     []string  `json:"names"`
	Profile   string    `json:"profile"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type eabToken struct {
	KeyID     string    `json:"keyId"`
	HMACKey   string    `json:"hmacKey"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// webProfile is IT-Security's standard profile: ECDSA P-256+ or RSA 3072+, default lifetimes, no wildcards.
func (e *env) webProfile() {
	e.call(e.approver(), "POST", "/api/v1/profiles", profileReq{
		Name:          "web",
		KeyAlgorithms: []keyRule{{"ECDSA", 256}, {"RSA", 3072}},
	}, http.StatusCreated, nil)
}

func (e *env) zone(name, team string) {
	e.team(team)
	e.call(e.approver(), "POST", "/api/v1/zones", map[string]string{"name": name, "team": team}, http.StatusCreated, nil)
}

// grantReq is a minimal valid Grant request body.
func grantReq(team, profile string, names ...string) map[string]any {
	return map[string]any{"team": team, "names": names, "profile": profile, "notificationAddresses": []string{team + "-ops@example.corp"}}
}

func (e *env) requestGrant(team, profile string, names ...string) grant {
	var g grant
	e.call(e.member(team), "POST", "/api/v1/grants", grantReq(team, profile, names...), http.StatusCreated, &g)
	return g
}

func (e *env) approve(id string) grant {
	var g grant
	e.call(e.approver(), "POST", "/api/v1/grants/"+id+"/approve", map[string]string{"comment": "ok"}, http.StatusOK, &g)
	return g
}

// approvedGrant sets up the web profile, a Zone for the team and an approved Grant for names.
func (e *env) approvedGrant(team, zone string, names ...string) grant {
	e.webProfile()
	e.zone(zone, team)
	return e.approve(e.requestGrant(team, "web", names...).ID)
}

func (e *env) eab(team, grantID string) eabToken {
	var tok eabToken
	e.call(e.member(team), "POST", "/api/v1/grants/"+grantID+"/eab-tokens", nil, http.StatusCreated, &tok)
	return tok
}

func (e *env) acmeClient() *acme.Client {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &acme.Client{Key: key, DirectoryURL: e.url + "/acme/directory"}
}

// enroll registers a new ACME Account bound to the Grant using a fresh EAB Token.
func (e *env) enroll(team, grantID string) *acme.Client {
	e.t.Helper()
	c := e.acmeClient()
	tok := e.eab(team, grantID)
	if _, err := c.Register(e.t.Context(), eabAccount(e.t, tok), nil); err != nil {
		e.t.Fatalf("register: %v", err)
	}
	return c
}

func eabAccount(t *testing.T, tok eabToken) *acme.Account {
	key, err := base64.RawURLEncoding.DecodeString(tok.HMACKey)
	if err != nil {
		t.Fatal(err)
	}
	return &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: tok.KeyID, Key: key}}
}

func csrFor(t *testing.T, key crypto.Signer, names ...string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func ecKey() crypto.Signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
}

// obtain runs a full ACME order for names and returns the chain (leaf first).
func obtain(ctx context.Context, c *acme.Client, key crypto.Signer, t *testing.T, names ...string) ([][]byte, error) {
	var ids []acme.AuthzID
	for _, n := range names {
		ids = append(ids, acme.AuthzID{Type: "dns", Value: n})
	}
	order, err := c.AuthorizeOrder(ctx, ids)
	if err != nil {
		return nil, err
	}
	chain, _, err := c.CreateCertFromOrder(ctx, order, csrFor(t, key, names...), true)
	return chain, err
}

func (e *env) rootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(e.get("/ca/root.pem")) {
		e.t.Fatal("no root certificate published")
	}
	return pool
}

func (e *env) verify(chain [][]byte, pool *x509.CertPool) *x509.Certificate {
	e.t.Helper()
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		e.t.Fatal(err)
	}
	inter := x509.NewCertPool()
	for _, der := range chain[1:] {
		c, _ := x509.ParseCertificate(der)
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: e.clock.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		e.t.Fatalf("certificate does not chain to root: %v", err)
	}
	return leaf
}

func acmeProblem(t *testing.T, err error) string {
	t.Helper()
	var ae *acme.Error
	switch e := err.(type) {
	case *acme.Error:
		ae = e
	case *acme.OrderError:
		if e.Problem != nil {
			ae = e.Problem
		}
	}
	if ae == nil {
		t.Fatalf("expected ACME problem, got %v", err)
	}
	return ae.ProblemType
}

func pemDecode(b []byte) []byte {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil
	}
	return p.Bytes
}

func (e *env) issuingCA() *x509.Certificate {
	e.t.Helper()
	c, err := x509.ParseCertificate(pemDecode(e.get("/ca/issuing.pem")))
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// list GETs one page of a list endpoint into items and returns the cursor of the next page.
func (e *env) list(token, path string, items any) string {
	e.t.Helper()
	var page struct {
		Items json.RawMessage `json:"items"`
		Next  string          `json:"next"`
	}
	e.call(token, "GET", path, nil, http.StatusOK, &page)
	if err := json.Unmarshal(page.Items, items); err != nil {
		e.t.Fatalf("GET %s: items %s: %v", path, page.Items, err)
	}
	return page.Next
}
