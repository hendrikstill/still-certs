# still-certs

An internal certificate authority for corporate TLS, shipped as one Go binary.

> [!WARNING]
> **still-certs is 100% vibecoded.** No human has reviewed a single line of it.
>
> | | |
> |---|---|
> | Lines of code read by a human | **0** |
> | Code reviews | Done by other AIs, who were very polite about it |
> | Security review | The AI asked itself. It said it's fine. |
> | Tests | Written by the same AI that wrote the bugs |
> | Vulnerability scans | Green, which proves only that nobody has looked yet |
> | Most-used instruction | `continou` |
>
> It's a showcase and a joke, in the spirit of "useless token". Trust it with your PKI about as much as you'd trust a golden retriever with your taxes: enthusiastic, well-meaning, and not legally liable. The audit log is hash-chained. The code is merely tamper-adjacent.

Product website with screenshots: [hendrikstill.github.io/still-certs](https://hendrikstill.github.io/still-certs/) (source in [`site/`](site/)).

Teams request a **Grant** for DNS names in their own **Zones**. IT-Security approves it once. From then on, workloads get and renew **Certificates** automatically over standard ACME (certbot, cert-manager, Traefik, lego) with External Account Binding. No human is involved in renewals. Every decision is written to a hash-chained audit log.

```
Team requests Grant ──► Approver (IT-Security) approves ──► Team creates EAB Token
                                                                   │
              Certificates issued & renewed automatically ◄── workload registers via ACME
```

## Features

- **Own CA**: import an Issuing CA signed by your corporate root, or generate a new Root and Issuing CA. CRL at `/crl`, no OCSP.
- **ACME (RFC 8555)** with mandatory External Account Binding. The approved Grant is the proof of control, so no DNS-01 or HTTP-01 challenges are needed ([ADR 0003](docs/adr/0003-grant-is-proof-of-control.md)).
- **Governance**:
  - Teams mapped to directory groups.
  - Zones owned by exactly one Team.
  - Certificate Profiles (key algorithms, lifetimes, wildcards, suffixes, Organizations).
  - Grants with approval, revocation, ticket links and a Triage inbox for IT-Security.
- **Roles from OIDC groups**: Team member, Team Admin, Approver, Auditor, Admin.
- **Notifications**:
  - E-mail (immediate or as Digests), with personal subscriptions.
  - Team and global webhooks, signed with HMAC-SHA256.
  - Expiry and renewal warnings.
- **Audit log**: append-only and hash-chained, with a verification endpoint.
- **PostgreSQL or CockroachDB** for production with several nodes, or embedded SQLite to evaluate ([ADR 0007](docs/adr/0007-shared-sql-serializable-postgres-family.md)).
- **Web console** embedded in the binary, with a **REST API** behind it.
- **GitOps-friendly settings**: everything in the config file; values present there are locked in the console ([ADR 0006](docs/adr/0006-file-settings-lock-console-settings.md)).

## Quick start

Requirements: Go 1.26 and an OIDC provider (Keycloak or Entra ID).

```sh
go build -o still-certs ./cmd/still-certs

export STILL_CERTS_KEK=$(head -c32 /dev/urandom | base64)   # keep this safe: it encrypts the CA key
export STILL_CERTS_DATABASE_URL='postgres://still_certs:…@db.corp/still_certs'  # omit to use SQLite
cp deploy/config.example.yaml config.yaml                   # edit externalURL, oidc, ca
./still-certs serve -config config.yaml
```

Releases ship as RPMs for RHEL 9/10 and Fedora (x86_64, aarch64) and as a multi-arch container image, `ghcr.io/hendrikstill/still-certs`; see [Install](docs/operator-guide.md#install).

To try it on your laptop without an identity provider, follow [Local setup](docs/local-setup.md).

For a first real installation, use `ca.mode: generate` with `ca.rootKeyOut` pointing to a writable path. Open `externalURL` in the browser and sign in.

`still-certs` expects TLS to be terminated in front of it, for example by a reverse proxy or an ingress.

## Documentation

| Document | For |
|---|---|
| [Local setup](docs/local-setup.md) | Trying everything on one machine with a development identity provider |
| [Operator guide](docs/operator-guide.md) | Installing, configuring, OIDC, CA setup, keys, backup |
| [User guide](docs/user-guide.md) | Using the console: Teams, Zones, Profiles, Grants, Machines, notifications |
| [ACME client guide](docs/acme.md) | Enrolling workloads with certbot, lego, cert-manager and Traefik |
| [REST API reference](docs/api.md) | Automation |
| [Glossary](GLOSSARY.md) | Domain terms |
| [ADRs](docs/adr/) | Architecture decisions |
| [Spec](docs/specs/0001-still-certs-v1.md) | v1 product specification |

## Development

```sh
go vet ./... && go test ./...
```

The integration tests in `internal/app` drive the whole application through its HTTP interface. They use SQLite unless `STILL_CERTS_TEST_DATABASE_URL` points at a PostgreSQL or CockroachDB server, where each test gets a fresh database. To run the suite against all three in throwaway containers:

```sh
tools/dbtest/run.sh                    # sqlite postgres cockroach; PODMAN=docker for Docker
```

Development helpers live in `tools/`: `devoidc` (an OIDC issuer with a user picker), `devtls` (an HTTPS front-end) and `devseed` (example data). See [Local setup](docs/local-setup.md).

### Packages and CI

```sh
packaging/rpm/build.sh v1.2.3 amd64                 # RPM into dist/
podman build -f Containerfile --build-arg VERSION=v1.2.3 -t still-certs .
```

`.github/workflows/build.yml` builds both on every push and pull request and scans them: govulncheck for the Go code and standard library, Trivy for dependencies, secrets, misconfigurations, the binaries and the image, and dependency review on pull requests. Fixable HIGH or CRITICAL findings fail the build. A weekly run rescans for new vulnerabilities. Pushes to `master` publish the image as `:edge`, `v*` tags publish the image, the RPMs, an SBOM and build provenance attestations as a GitHub release. Dependabot keeps Go modules, actions and the digest-pinned base images current.

### Website

The product website in `site/` is static HTML and CSS. The `Pages` workflow deploys it to GitHub Pages on every push to `master` that touches `site/`. In the repository settings, set Pages → Source to **GitHub Actions**.

After a UI change, regenerate the screenshots and the usage GIF (`site/screenshots/flow.gif`):

```sh
./tools/screenshots/run.sh
```

The script builds still-certs, starts it with `devoidc` on spare ports, seeds example data and drives headless Chromium. It needs Node 22+ with npm and Chromium; set `CHROMIUM=` to point at another browser binary.

## Status

The following parts of the v1 spec are not implemented yet:

- Grant Revisions and Re-approval
- Grant Transfer
- Profile Versions with grace periods
- HTTP-01 for Grants
- Audit Sinks
- The CLI beyond `serve`
- The MCP server
- Packaging (RPM, OCI image, Helm chart)
