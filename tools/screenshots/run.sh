#!/usr/bin/env bash
# Regenerates the product website screenshots in site/screenshots from a throwaway, seeded still-certs.
# Needs Go, Node 22+ with npm, and Chromium (CHROMIUM=... to override). Run from the repository root.
set -euo pipefail

OIDC=127.0.0.1:5571
HTTP=127.0.0.1:8071
OUT=${OUT:-site/screenshots}
T=$(mktemp -d)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$T"; }
trap cleanup EXIT

go build -ldflags "-X github.com/hendrikstill/still-certs/internal/version.Version=${VERSION:-preview}" -o "$T/still-certs" ./cmd/still-certs
go build -o "$T/devoidc" ./tools/devoidc

config() {
	cat > "$T/config.yaml" <<YAML
listen: "$HTTP"
externalURL: "$1"
databasePath: "$T/data/still-certs.db"
keyEncryptionKey: "ZGV2LW9ubHktZGV2LW9ubHktZGV2LW9ubHktZGV2LW8="
oidc:
  issuer: "http://$OIDC"
  clientID: "still-certs"
  approverGroups: ["it-security"]
  adminGroups: ["still-certs-admins"]
  auditorGroups: ["auditors"]
ca:
  mode: generate
  commonName: "Example Corp"
  rootKeyOut: "$T/data/root-key.pem"
notifications:
  timeZone: "Europe/Berlin"
  itSecurityMailbox: "it-security@example.corp"
YAML
}

serve() {
	"$T/still-certs" serve -config "$T/config.yaml" > "$T/server.log" 2>&1 &
	pids+=($!)
	for _ in $(seq 50); do curl -sf "http://$HTTP/healthz" > /dev/null && return; sleep 0.2; done
	cat "$T/server.log"; exit 1
}

"$T/devoidc" -addr "$OIDC" > "$T/oidc.log" 2>&1 &
pids+=($!)
sleep 0.5

# Use production-like URLs in Certificates and dialogs: the seed reaches certs.example.corp through the
# server itself acting as HTTP proxy, which works because Go's server routes absolute-form requests by path.
config "http://certs.example.corp"
serve
HTTP_PROXY="http://$HTTP" NO_PROXY= go run ./tools/devseed -url "http://certs.example.corp" -oidc "http://$OIDC" -cacert /nonexistent
kill "${pids[-1]}"; wait "${pids[-1]}" 2>/dev/null || true
config "https://certs.example.corp"
serve

mkdir -p "$OUT"
npm ci --prefix tools/screenshots --silent --no-audit --no-fund
node tools/screenshots/shoot.mjs "http://$HTTP" "http://$OIDC" "$OUT"
