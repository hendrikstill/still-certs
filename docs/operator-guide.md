# Operator guide

How to install, configure and run still-certs. For the domain terms (Team, Zone, Grant, Machine, and so on) see the [glossary](../GLOSSARY.md).

## Architecture in one paragraph

still-certs is a single binary (`still-certs serve`). It contains:

- the ACME server (`/acme/`)
- the REST API (`/api/v1/`)
- the web console (`/`)
- the CA (`/crl`, `/ca/*.pem`)
- a background notifier for e-mail and webhooks

All state lives in one database: PostgreSQL or CockroachDB in production, so several nodes can run side by side, or an embedded SQLite file for evaluation on a single node (see [Database](#database)). Secrets in the database are encrypted with a 32-byte **key encryption key** (KEK) that you supply at startup: the generated Issuing CA key, EAB HMAC keys, and the SMTP and webhook secrets. Users sign in through your OIDC provider; roles and Team membership come from the token's groups claim.

```
             TLS terminating proxy / ingress
                          │ http
  ┌───────────────────────▼────────────────────────┐
  │ still-certs serve                               │
  │  /acme/*  /api/v1/*  /  /crl  /ca/*.pem /healthz│
  │  notifier ──► SMTP, webhooks                    │
  └───────────────┬─────────────────────────────────┘
                  │
     PostgreSQL / CockroachDB   (or still-certs.db, SQLite)
```

## Requirements

- Linux, either a VM or a container. The binary is static Go with the time zone database embedded.
- A TLS-terminating reverse proxy or ingress in front. still-certs itself serves plain HTTP.
- PostgreSQL 14 or later, or CockroachDB 23.2 or later. SQLite is enough to evaluate.
- An OIDC provider: Keycloak or Entra ID.
- Optionally, an SMTP relay for e-mail.

## Install

### RPM (RHEL 9/10, Fedora)

Download the RPM for your architecture from the [GitHub release](https://github.com/hendrikstill/still-certs/releases) and check it against `SHA256SUMS` and the build provenance:

```sh
gh attestation verify still-certs-1.2.3-1.x86_64.rpm --repo hendrikstill/still-certs
sudo dnf install ./still-certs-1.2.3-1.x86_64.rpm
```

The package installs:

| Path | |
|---|---|
| `/usr/bin/still-certs` | The binary |
| `/etc/still-certs/config.yaml` | The example configuration, `root:still-certs 0640`. Upgrades keep your edits. |
| `/usr/lib/systemd/system/still-certs.service` | The hardened unit shown in [systemd](#systemd) |
| `/usr/share/doc/still-certs/operator-guide.md` | This guide |

It also creates the system user and group `still-certs`. The service is not enabled. Upgrades restart it if it is running; removal stops and disables it but keeps `/etc/still-certs` edits and `/var/lib/still-certs`.

### Container image

```sh
podman pull ghcr.io/hendrikstill/still-certs:1.2.3
gh attestation verify oci://ghcr.io/hendrikstill/still-certs:1.2.3 --repo hendrikstill/still-certs
```

The image holds only the static binary on `distroless/static`: CA certificates and a passwd file, no shell, no package manager. It runs as UID 65532 and works with a read-only root filesystem and no capabilities. It reads `/etc/still-certs/config.yaml`; mount the configuration there. For SQLite, mount a volume at `/var/lib/still-certs`.

```sh
podman run -d --name still-certs --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 8080:8080 -e STILL_CERTS_KEK -e STILL_CERTS_DATABASE_URL \
  -v ./config.yaml:/etc/still-certs/config.yaml:ro,Z \
  ghcr.io/hendrikstill/still-certs:1.2.3
```

Tags: `1.2.3` and `1.2` for releases, `edge` for the latest `master`, `sha-<commit>` for every published build. Every image carries an SBOM and provenance attestation.

### From source

```sh
go build -o still-certs ./cmd/still-certs
```

To stamp a release version, add `-ldflags "-X github.com/hendrikstill/still-certs/internal/version.Version=v1.2.3"`. Without it, the version is the git commit the binary was built from, with `-dirty` for uncommitted changes, or `dev` under `go run`. `still-certs version` prints it, the server logs it at startup, and the console shows it at the bottom of the sidebar. `packaging/rpm/build.sh v1.2.3 amd64` builds the RPM into `dist/`, and `podman build -f Containerfile --build-arg VERSION=v1.2.3 .` builds the image.

## Run

```sh
STILL_CERTS_KEK=... still-certs serve -config /etc/still-certs/config.yaml
```

- `-config` defaults to `/etc/still-certs/config.yaml`.
- The server stops gracefully on SIGTERM or SIGINT and drains requests for up to 10 seconds.
- `GET /healthz` answers `ok`. Use it for liveness and readiness probes.

### systemd

The RPM installs this unit. It reads the KEK from an encrypted systemd credential and, optionally, environment variables such as `STILL_CERTS_DATABASE_URL` from `/etc/still-certs/still-certs.env`. `systemd-analyze security still-certs` rates it 1.2 (OK).

```sh
head -c32 /dev/urandom | base64 > kek.b64
sudo systemd-creds encrypt --name=kek kek.b64 /etc/still-certs/kek.cred   # then store kek.b64 in your vault and delete it
sudo systemctl enable --now still-certs
```

```ini
# /usr/lib/systemd/system/still-certs.service
[Unit]
Description=still-certs internal CA
Documentation=file:///usr/share/doc/still-certs/operator-guide.md
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=still-certs
Group=still-certs
# KEK from systemd-creds: systemd-creds encrypt --name=kek kek.b64 /etc/still-certs/kek.cred
LoadCredentialEncrypted=kek:/etc/still-certs/kek.cred
# Optional, mode 0640: STILL_CERTS_DATABASE_URL=postgres://...
EnvironmentFile=-/etc/still-certs/still-certs.env
ExecStart=/bin/sh -c 'STILL_CERTS_KEK=$$(cat "$${CREDENTIALS_DIRECTORY}/kek") exec /usr/bin/still-certs serve -config /etc/still-certs/config.yaml'
Restart=on-failure
StateDirectory=still-certs
StateDirectoryMode=0750
UMask=0077

# Hardening: no privileges, read-only system, network only via IP and Unix sockets.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources

[Install]
WantedBy=multi-user.target
```

### Kubernetes

With PostgreSQL or CockroachDB, run as many replicas as you like: put `STILL_CERTS_DATABASE_URL` in a Secret. With SQLite, run a single replica with a `ReadWriteOnce` volume for `databasePath` and the `Recreate` deployment strategy. Store the KEK in a Secret and expose it as `STILL_CERTS_KEK`. Mount `config.yaml` from a ConfigMap; for GitOps, set `console.settingsReadOnly: true`, as described in [Settings and GitOps](#settings-and-gitops).

## Configuration file

The complete example is in [`deploy/config.example.yaml`](../deploy/config.example.yaml).

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8443` | Address the HTTP server listens on. The server speaks plain HTTP. |
| `externalURL` | (required) | Public `https://` URL. It is embedded in every Certificate (CRL and CA Issuers URLs), in ACME URLs and in e-mail links. Relying parties must be able to reach it. |
| `databaseURL` | – | `postgres://…` URL of a PostgreSQL or CockroachDB database. Prefer the environment variable `STILL_CERTS_DATABASE_URL`, which overrides this key, because the URL may carry a password. See [Database](#database). |
| `databasePath` | – | The SQLite file, used when `databaseURL` is empty. Its directory must be writable, because of the WAL files. |
| `keyEncryptionKey` | – | Base64 encoding of 32 random bytes. Prefer the environment variable `STILL_CERTS_KEK`, which overrides this key. |
| `oidc.*` | | See [OIDC](#oidc). |
| `ca.*` | | See [Certificate authority](#certificate-authority). |
| `console.settingsReadOnly` | `false` | Locks every setting in the console. |
| `notifications.pollInterval` | `2s` | How often the notifier picks up new events. File only. |
| `notifications.smtp`, `.itSecurityMailbox`, `.timeZone`, `.webhooks`, `tickets`, `triage` | | Operational settings. They can also be set in the console; see [Settings and GitOps](#settings-and-gitops). |

The process refuses to start if the file contains an invalid value, for example a bad time zone, a webhook without a secret or an invalid ticket key pattern.

### Generating the KEK

```sh
head -c32 /dev/urandom | base64
```

**Back up the KEK separately from the database.** Without it the database is useless: the generated Issuing CA key, the EAB Tokens and the settings secrets cannot be decrypted. still-certs cannot rotate the KEK yet.

## Database

Set `databaseURL` (or `STILL_CERTS_DATABASE_URL`) for production:

```sh
STILL_CERTS_DATABASE_URL='postgres://still_certs:secret@db.corp:5432/still_certs?sslmode=verify-full'
# CockroachDB
STILL_CERTS_DATABASE_URL='postgresql://still_certs@crdb.corp:26257/still_certs?sslmode=verify-full&sslrootcert=/etc/still-certs/crdb-ca.pem'
```

- Create an empty database and a user that owns it. still-certs creates and migrates its tables at startup and refuses to start against a schema from a newer version.
- Every node of a deployment uses the same database and the same KEK. Nodes coordinate only through the database: transactions are serializable and retried on conflicts, and each delivery is sent by exactly one node.
- Without `databaseURL`, still-certs uses the SQLite file at `databasePath`. SQLite supports one node only. There is no migration from SQLite to PostgreSQL; start production on PostgreSQL.

The design is recorded in [ADR 0007](adr/0007-shared-sql-serializable-postgres-family.md).

## Certificate authority

### Import mode (default, recommended)

Use an Issuing CA signed by your existing corporate root, so that Certificates are trusted wherever that root is.

```yaml
ca:
  mode: import
  issuingCertFile: /etc/still-certs/issuing.pem
  issuingKeyFile: /etc/still-certs/issuing-key.pem   # PEM private key; protect with file permissions
  rootCertFile: /etc/still-certs/root.pem            # optional, published at /ca/root.pem
```

Create the Issuing CA with your root CA tooling:

- CA:TRUE, with `pathLen:0`.
- Key usages `keyCertSign` and `cRLSign`.
- Ideally, name constraints on your internal domains.

In import mode, the Issuing CA key is read from the file and is not encrypted by the KEK.

### Generate mode

still-certs creates a new hierarchy on first start:

- a Root CA (ECDSA P-384, valid for 20 years)
- an Issuing CA (ECDSA P-384, valid for 5 years)

```yaml
ca:
  mode: generate
  commonName: "Example Corp"
  rootKeyOut: /var/lib/still-certs/root-key.pem
```

- The **root private key is written once** to `rootKeyOut` (mode 0600, never overwritten) and is not stored anywhere else. Move it offline right away.
- The Issuing CA and its key, sealed with the KEK, are stored in the database.
- Later starts load the hierarchy from the database.
- Distribute `/ca/root.pem` to your trust stores.

### Published CA endpoints

| Path | Content |
|---|---|
| `/ca/root.pem` | Root CA certificate (404 if none is configured) |
| `/ca/issuing.pem` | Issuing CA certificate, also the CA Issuers URL in every Certificate |
| `/crl` | DER CRL. It is generated on request and is valid for 24 hours. Its URL is in every Certificate. |

There is no OCSP.

## OIDC

The console is a public OIDC client and uses the authorization code flow with PKCE:

- scope `openid`
- redirect URI `<externalURL>/`

The API accepts the user's **ID token** as `Authorization: Bearer …`. It checks the issuer and the `clientID` audience.

```yaml
oidc:
  issuer: https://login.example.corp/realms/corp
  clientID: still-certs
  groupsClaim: groups                 # default "groups"
  approverGroups: ["it-security"]     # IT-Security: Teams, Zones, Profiles, approvals, any revocation
  adminGroups: ["still-certs-admins"] # Settings, notification deliveries, Teams
  auditorGroups: ["auditors"]         # read-only access to everything
```

- Group values are matched **exactly** against the token's groups claim.
- Team member and Team Admin groups are not set in this file. Approvers or Admins register them per Team in the console ([ADR 0004](adr/0004-teams-registered-membership-from-directory.md)).
- Membership is read live from each token, so removing someone from a group removes their access when their token expires.
- The ID token should carry an `email` claim. It is the address for the user's Personal Subscriptions.

### Keycloak

1. Create a client `still-certs`:
   - Client authentication: off (public client)
   - Standard flow: on
   - Valid redirect URIs: `https://certs.example.corp/`
   - Web origins: `https://certs.example.corp`
2. Add a **Group Membership** mapper to the client's dedicated scope:
   - Token claim name: `groups`
   - Add to ID token: on
   - Full group path: on or off

   Use the same form, path or plain name, everywhere in still-certs, for example `/it-security`.

### Entra ID

1. Register a single-page application with redirect URI `https://certs.example.corp/`.
2. Under **Token configuration**:
   - Add a groups claim emitted as *Group ID* in the ID token.
   - Add the optional claim `email`.
3. Under **Enterprise application → Properties**, assign the relevant groups. Set the groups claim to emit **only groups assigned to the application**. Otherwise users in many groups get a group overage claim, and still-certs refuses their sign-in with a clear message.
4. Use the group object IDs (GUIDs) in `approverGroups`, `adminGroups` and `auditorGroups`, and when you register Teams.
5. Set `issuer` to `https://login.microsoftonline.com/<tenant-id>/v2.0`.

## Settings and GitOps

These operational settings can come from the config file or from the console's **Settings** page ([ADR 0006](adr/0006-file-settings-lock-console-settings.md)):

| Setting | Config path |
|---|---|
| SMTP | `notifications.smtp` |
| IT-Security mailbox | `notifications.itSecurityMailbox` |
| Default time zone | `notifications.timeZone` |
| Global webhooks | `notifications.webhooks` |
| Ticket system | `tickets` |
| Triage thresholds | `triage` |

How the effective value is decided:

- Precedence is **config file, then console, then default**.
- A setting that is **present** in the file is **locked** in the console, even if its value is empty. This lets you pin "no webhooks" with `webhooks: []`.
- `console.settingsReadOnly: true` locks all of them, so the running configuration is exactly the file.
- Console changes apply immediately without a restart and are audited as `settings.changed`, with old and new values. Secrets appear only as "changed".
- Secrets (the SMTP password and webhook secrets) are write-only in the console and stored encrypted.
- **Export as YAML** on the Settings page, or `GET /api/v1/settings/export`, prints the effective settings without secrets. Commit them to move a console-managed installation to GitOps.

Everything else is file-only and needs a restart: listen address, external URL, database, KEK, OIDC, CA and poll interval.

### Notification settings

- **SMTP**:
  - STARTTLS is used when the server offers it.
  - Without `smtp.host`, no e-mail is sent, and a warning is logged at startup.
  - Admins can send a test mail from the Settings page.
- **itSecurityMailbox** receives:
  - Grant requests waiting for approval
  - escalations after 3 working days
  - 7-day Grant expiry warnings
- **timeZone** (IANA name, default `UTC`) is used for:
  - Digests at 08:00
  - counting working days, Monday to Friday
- **Global webhooks** receive events of all Teams in their categories (`decisions`, `security`, `warnings`, `failures`), for example for a SIEM. Requests are signed:

  ```
  X-Still-Certs-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
  ```

  Verify the signature and reject old timestamps. Team Admins configure their own Team webhook in the console.
- **Delivery**:
  - Failed deliveries are retried with backoff, from 1 minute up to 1 hour, and given up after 24 hours.
  - Admins see every delivery on the **Notifications** page and can resend those that were given up.

### Ticket system

```yaml
tickets:
  system: Jira
  urlTemplate: https://jira.example.corp/browse/{key}
  keyPattern: ^[A-Z][A-Z0-9_]+-[0-9]+$
  required: false   # true: every Grant request needs a ticket key
```

### Triage thresholds

These define IT-Security's work queues on the Grants page. The values are in days; `0` means the default.

```yaml
triage:
  staleDays: 3     # pending requests waiting longer than this
  endingDays: 30   # active Grants expiring within this
  unusedDays: 14   # approved longer ago than this but no active Machine
  idleDays: 90     # active Machine but no issuance for this long
```

## Audit log

- Every state change is appended to a hash-chained audit log in the database. This covers Teams, Zones, Profiles, Grants, EAB Tokens, Machines, issuance and rejections, revocations, failed or resent notifications, test mails and settings.
- Auditors and Admins browse and filter it on the **Audit log** page.
- `GET /api/v1/audit/verify` recomputes the chain and returns `{valid, events, firstInvalidSeq}`.
- Streaming to Audit Sinks (syslog, Elasticsearch) is not implemented yet.

## Backup and restore

Back up these three things, each in its own place:

1. **The database.** On PostgreSQL, use your usual backups (`pg_dump`, base backups with WAL archiving); on CockroachDB, `BACKUP DATABASE`. For SQLite, make a consistent online copy:

   ```sh
   sqlite3 /var/lib/still-certs/still-certs.db ".backup '/backup/still-certs-$(date +%F).db'"
   ```

   Do not copy the `.db` file alone while the service is running, because recent changes may still be in the `-wal` file.
2. **The KEK**, kept separately, for example in a password vault.
3. **In import mode**, the Issuing CA certificate and key files. **In generate mode**, the offline root key.

To restore, stop every node, restore the database (for SQLite, put the file in place without stale `-wal` or `-shm` files), and start the nodes with the same KEK.

## Security notes

- Restrict who can reach `/api` and `/acme` at the network level where possible.
- Every Certificate is bound to a Grant that IT-Security approved. A stolen ACME account key can only obtain names of that one Grant, and only until a Team member or Approver deactivates the Machine.
- Keep Certificate lifetimes short in your Profiles. The default is 30 days.
- The console sends a strict Content-Security-Policy and keeps the user's token in `sessionStorage` only.
