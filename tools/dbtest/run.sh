#!/usr/bin/env bash
# Runs the test suite against SQLite, PostgreSQL and CockroachDB in throwaway containers.
#   tools/dbtest/run.sh                    # all three
#   tools/dbtest/run.sh postgres cockroach # a selection
# PODMAN picks the container CLI, e.g. PODMAN=docker or PODMAN="flatpak-spawn --host podman" in a toolbox.
set -euo pipefail
cd "$(dirname "$0")/../.."
PODMAN=${PODMAN:-podman}
dbs=("$@")
[ ${#dbs[@]} -gt 0 ] || dbs=(sqlite postgres cockroach)

started=()
cleanup() { for c in "${started[@]}"; do $PODMAN rm -f "$c" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT

wait_for() { # name, command…
  local name=$1; shift
  for _ in $(seq 60); do
    if $PODMAN exec "$name" "$@" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  echo "$name did not become ready" >&2; exit 1
}

for db in "${dbs[@]}"; do
  case $db in
  sqlite)
    echo "== SQLite"
    go test -count=1 ./...
    ;;
  postgres)
    echo "== PostgreSQL"
    $PODMAN run -d --rm --name still-certs-test-pg -p 127.0.0.1:55432:5432 \
      -e POSTGRES_USER=test -e POSTGRES_PASSWORD=test docker.io/library/postgres:17-alpine >/dev/null
    started+=(still-certs-test-pg)
    wait_for still-certs-test-pg pg_isready -U test -h 127.0.0.1
    STILL_CERTS_TEST_DATABASE_URL='postgres://test:test@127.0.0.1:55432/postgres?sslmode=disable' go test -count=1 ./...
    ;;
  cockroach)
    echo "== CockroachDB"
    $PODMAN run -d --rm --name still-certs-test-crdb -p 127.0.0.1:56257:26257 \
      docker.io/cockroachdb/cockroach:latest-v25.2 start-single-node --insecure >/dev/null
    started+=(still-certs-test-crdb)
    wait_for still-certs-test-crdb ./cockroach sql --insecure -e 'SELECT 1'
    # every test migrates a fresh database, and schema changes are slow on CockroachDB
    STILL_CERTS_TEST_DATABASE_URL='postgresql://root@127.0.0.1:56257/defaultdb?sslmode=disable' go test -count=1 -timeout 30m ./...
    ;;
  *) echo "unknown database $db (sqlite, postgres, cockroach)" >&2; exit 2 ;;
  esac
done
