// Command devoidc is a development-only OIDC issuer for running still-certs locally.
// It signs ID tokens for a fixed set of test users without passwords. Never expose it.
//
//	GET  /token?sub=alice&groups=a,b   -> raw signed ID token (for curl)
//	GET  /auth?...                     -> user picker, then redirect with ?code=&state=
//	POST /token (authorization_code)   -> {id_token, access_token} after PKCE S256 check
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type user struct {
	Sub, Label string
	Groups     []string
}

var users = []user{
	{"alice", "Alice - Team shop", []string{"still-certs-team-shop"}},
	{"bob", "Bob - Team blog", []string{"still-certs-team-blog"}},
	{"carol", "Carol - Team Admin shop, member blog", []string{"still-certs-team-shop", "still-certs-team-shop-admins", "still-certs-team-blog"}},
	{"ivy", "Ivy - IT-Security (Approver)", []string{"it-security"}},
	{"isaac", "Isaac - IT-Security (Approver)", []string{"it-security"}},
	{"aldo", "Aldo - Auditor", []string{"auditors"}},
	{"adam", "Adam - Admin", []string{"still-certs-admins"}},
}

type grant struct {
	u                                  user
	challenge, redirect, client, nonce string
	exp                                time.Time
}

var (
	mu    sync.Mutex
	codes = map[string]grant{}
)

var picker = template.Must(template.New("p").Parse(`<!doctype html><html><head><meta charset="utf-8"><title>Dev sign-in</title>
<style>body{font:14px system-ui;background:#f4f6f8;display:grid;place-items:center;height:100vh;margin:0}
.c{background:#fff;border:1px solid #d9dee4;border-radius:8px;padding:24px 28px;width:340px;box-shadow:0 2px 8px #0001}
h1{font-size:16px;margin:0 0 4px}p{color:#5b6670;margin:0 0 16px}button{display:block;width:100%;text-align:left;margin:6px 0;padding:10px 12px;
border:1px solid #d9dee4;border-radius:6px;background:#fff;cursor:pointer;font:inherit}button:hover{border-color:#2563eb;background:#f0f5ff}</style></head>
<body><form class="c" method="post"><h1>Development identity provider</h1><p>Not for production. Choose a user:</p>
{{range .}}<button name="sub" value="{{.Sub}}">{{.Label}}</button>{{end}}</form></body></html>`))

func cors(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}

func main() {
	addr := flag.String("addr", "127.0.0.1:5556", "listen address (keep it on loopback)")
	flag.Parse()
	iss := "http://" + *addr
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "dev"))
	sign := func(sub, aud, nonce string, groups []string) string {
		now := time.Now()
		claims := map[string]any{"iss": iss, "aud": aud, "sub": sub, "iat": now.Unix(), "exp": now.Add(12 * time.Hour).Unix(), "groups": groups, "email": sub + "@example.corp"}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		tok, _ := jwt.Signed(signer).Claims(claims).Serialize()
		return tok
	}
	http.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "jwks_uri": iss + "/jwks", "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token",
			"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	http.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "dev", Algorithm: "RS256", Use: "sig"}}})
	})
	http.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("redirect_uri") == "" {
			http.Error(w, "need response_type=code, PKCE S256 and redirect_uri", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet {
			picker.Execute(w, users)
			return
		}
		r.ParseForm()
		var u *user
		for i := range users {
			if users[i].Sub == r.PostForm.Get("sub") {
				u = &users[i]
			}
		}
		if u == nil {
			http.Error(w, "unknown user", http.StatusBadRequest)
			return
		}
		b := make([]byte, 16)
		rand.Read(b)
		code := hex.EncodeToString(b)
		mu.Lock()
		codes[code] = grant{*u, q.Get("code_challenge"), q.Get("redirect_uri"), q.Get("client_id"), q.Get("nonce"), time.Now().Add(time.Minute)}
		mu.Unlock()
		to, _ := url.Parse(q.Get("redirect_uri"))
		v := to.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		to.RawQuery = v.Encode()
		http.Redirect(w, r, to.String(), http.StatusFound)
	})
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		switch r.Method {
		case http.MethodOptions:
			return
		case http.MethodGet:
			var groups []string
			if g := r.URL.Query().Get("groups"); g != "" {
				groups = strings.Split(g, ",")
			}
			w.Write([]byte(sign(r.URL.Query().Get("sub"), "still-certs", "", groups)))
			return
		}
		r.ParseForm()
		f := r.PostForm
		mu.Lock()
		g, ok := codes[f.Get("code")]
		delete(codes, f.Get("code"))
		mu.Unlock()
		sum := sha256.Sum256([]byte(f.Get("code_verifier")))
		if !ok || time.Now().After(g.exp) || f.Get("grant_type") != "authorization_code" || f.Get("redirect_uri") != g.redirect ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		tok := sign(g.u.Sub, g.client, g.nonce, g.u.Groups)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id_token": tok, "access_token": tok, "token_type": "Bearer", "expires_in": 43200})
	})
	log.Println("development OIDC issuer on", iss, "- not for production")
	log.Fatal(http.ListenAndServe(*addr, nil))
}
