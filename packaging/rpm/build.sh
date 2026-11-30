#!/bin/sh
# Builds the static binary and the RPM into dist/.
#   packaging/rpm/build.sh <version> [goarch]
# <version> is a release tag (v1.2.3, v1.2.3-rc.1) or a git commit for snapshots.
# Set RPM_SIGNING_KEY_FILE (and NFPM_RPM_PASSPHRASE) to sign the package.
set -eu
version=${1:?usage: build.sh <version> [goarch]}
export GOARCH=${2:-amd64}
cd "$(dirname "$0")/../.."

case $version in
  v[0-9]*.[0-9]*.[0-9]*) rpm_version=${version#v} ;;
  *) rpm_version="0.0.0~git$version" ;;
esac
# RPM versions cannot contain '-'; '~' sorts pre-releases before the release.
export RPM_VERSION=$(printf %s "$rpm_version" | tr - '~')
binary=dist/build/still-certs
export RPM_SIGNING_KEY_FILE=${RPM_SIGNING_KEY_FILE:-}

CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false \
  -ldflags "-w -X github.com/hendrikstill/still-certs/internal/version.Version=$version" \
  -o "$binary" ./cmd/still-certs
# nfpm must run on the build host, not the target architecture.
GOARCH=$(go env GOHOSTARCH) GOBIN="$PWD/dist/tools" go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0
dist/tools/nfpm package -f packaging/rpm/nfpm.yaml -p rpm -t dist/
