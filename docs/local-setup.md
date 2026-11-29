# Local setup

This guide runs still-certs on one machine with throwaway data so you can click through the console, request and approve Grants, and enroll a real ACME client. Nothing here is fit for production.

You need Go 1.26. Run every command from the repository root.

## What runs where

| Process | Address | Purpose |
|---|---|---|
| `tools/devoidc` | http://127.0.0.1:5556 | Development OIDC issuer. Instead of passwords it shows a list of example users. |
| `still-certs` | http://127.0.0.1:8080 | The server, configured by [`deploy/local/config.yaml`](../deploy/local/config.yaml). Data lives in `deploy/local/data/`, which git ignores. |
| `tools/devtls` | https://127.0.0.1:9443 | HTTPS front-end with a fresh self-signed certificate. ACME clients refuse plain-HTTP directories, so `externalURL` points here. |

## 1. Start the three processes

Use three terminals and start `devoidc` first: still-certs fetches the OIDC discovery document at startup and exits if it cannot.

```sh
# terminal 1
go run ./tools/devoidc

# terminal 2
go run ./cmd/still-certs serve -config deploy/local/config.yaml

# terminal 3
go run ./tools/devtls
```

On first start, still-certs generates a Root CA and an Issuing CA (ECDSA P-384). It writes the root key to `deploy/local/data/root-key.pem` and stores the issuing key, sealed, in the database. `devtls` writes the certificate that clients must trust to `deploy/local/data/devtls.pem`; the certificate changes on every start.

## 2. Sign in

Open http://127.0.0.1:8080 and pick a user. The groups map to roles through `deploy/local/config.yaml`:

| User | Groups | Role |
|---|---|---|
| alice | `still-certs-team-shop` | Member of Team shop |
| bob | `still-certs-team-blog` | Member of Team blog |
| carol | `still-certs-team-shop`, `still-certs-team-shop-admins`, `still-certs-team-blog` | Team Admin of shop, member of blog |
| ivy, isaac | `it-security` | Approver |
| aldo | `auditors` | Auditor |
| adam | `still-certs-admins` | Admin: Settings page |

To switch users, sign out and pick another one. A private browser window keeps a second user signed in at the same time, because the console keeps its token in `sessionStorage`.

The console also works on https://127.0.0.1:9443 once you accept the browser's certificate warning.

## 3. Fill in example data (optional)

```sh
go run ./tools/devseed
```

The seed creates:

- the Profiles `web-server` and `internal-service`
- Teams `shop` and `blog` with their Zones
- Grants in several states (pending, approved, rejected)
- five Machines enrolled through ACME, with Certificates, one of them revoked

It needs an empty database, because it creates objects with fixed names. Run it against a fresh `deploy/local/data/` (see [Reset](#reset)).

## 4. Walk through the core flow by hand

If you skipped the seed, create the basics first:

1. **ivy**, under Profiles: create a Profile, for example `web-server` with suffix `example.corp`.
2. **ivy**, under Teams: **Register Team** `shop` with the OIDC groups `still-certs-team-shop` (members) and `still-certs-team-shop-admins` (Team Admins). Add the Zone `shop.example.corp`.

Then:

1. **alice**, with **Request a Grant**: request `www.shop.example.corp` for Team shop with Profile `web-server`.
2. **ivy**: the request shows up in the Triage inbox. Approve it.
3. **alice**: open the Grant and click **Enroll a machine**. Copy the Key ID and the HMAC key; they are shown once.

## 5. Enroll with a real ACME client

lego needs no installation; `go run` fetches it. This uses lego v4; with lego v5 (`lego --version`), see the v5 syntax in the [ACME client guide](acme.md#lego).

```sh
LEGO_CA_CERTIFICATES=deploy/local/data/devtls.pem \
go run github.com/go-acme/lego/v4/cmd/lego@latest \
  --path /tmp/lego --accept-tos --email ops@example.corp \
  --server https://127.0.0.1:9443/acme/directory \
  --eab --kid eab_… --hmac … \
  --key-type ec256 --domains www.shop.example.corp \
  --http --http.port 127.0.0.1:5002 run
```

- `LEGO_CA_CERTIFICATES` makes lego trust the `devtls` certificate.
- `--http` is only there because lego insists on a challenge solver. still-certs never sends a challenge: the Grant already authorizes the names, so lego logs "authorization already valid".
- An EAB Token is single use. Run lego again with `renew` instead of `run` and without `--eab`, or create a new token for a new Machine.

The console's **Enroll a machine** dialog shows the same command for your Grant, using `externalURL`.

The Machine appears on the Grant, and the Certificate under Certificates. Inspect it:

```sh
openssl x509 -in /tmp/lego/certificates/www.shop.example.corp.crt -noout -subject -issuer -ext subjectAltName
```

For certbot, cert-manager and Traefik, see the [ACME client guide](acme.md). They also need to trust `devtls.pem`.

## 6. Poke the API

`devoidc` hands out ID tokens without a browser, which is handy for curl:

```sh
TOKEN=$(curl -s 'http://127.0.0.1:5556/token?sub=aldo&groups=auditors')
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/me
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/audit/verify
```

Public endpoints need no token:

```sh
curl -s http://127.0.0.1:8080/ca/root.pem | openssl x509 -noout -subject
curl -s http://127.0.0.1:8080/crl | openssl crl -inform DER -noout -text
```

See the [REST API reference](api.md) for everything else.

## 7. E-mail (optional)

Notifications are sent by SMTP. To see them, run a mail catcher such as [Mailpit](https://mailpit.axllent.org/) on port 1025. Then either uncomment the `smtp` block in `deploy/local/config.yaml`, or sign in as **adam** and set SMTP under Settings. Mailpit shows the mails at http://127.0.0.1:8025.

## Reset

Stop still-certs and delete the data directory:

```sh
rm -rf deploy/local/data
```

The next start generates a new CA. Restart `devtls` too, since it writes its certificate into the same directory.

## PostgreSQL or CockroachDB instead of SQLite

The local config uses SQLite. To try the production database, start one in a container and point still-certs at it. A new database generates a new CA, so start from an empty `deploy/local/data/` (see [Reset](#reset)); otherwise still-certs refuses to overwrite the existing root key.

```sh
podman run -d --rm --name still-certs-pg -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=still_certs -e POSTGRES_PASSWORD=still_certs docker.io/library/postgres:17-alpine
STILL_CERTS_DATABASE_URL='postgres://still_certs:still_certs@127.0.0.1:5432/still_certs?sslmode=disable' \
  go run ./cmd/still-certs serve -config deploy/local/config.yaml

# or CockroachDB
podman run -d --rm --name still-certs-crdb -p 127.0.0.1:26257:26257 \
  docker.io/cockroachdb/cockroach:latest-v25.2 start-single-node --insecure
STILL_CERTS_DATABASE_URL='postgresql://root@127.0.0.1:26257/defaultdb?sslmode=disable' \
  go run ./cmd/still-certs serve -config deploy/local/config.yaml
```

To run a second node, start another `serve` with the same URL, from a copy of the config with a different `listen` port. To reset, remove the container (`podman rm -f still-certs-pg`) together with `deploy/local/data`.

## Different ports

If a tool exits with "address already in use", or a client sees a certificate that isn't `still-certs devtls`, another program already holds the port. Check with `ss -ltnp`.

All three tools take flags: `devoidc -addr`, `devtls -addr -upstream -cert-out` and `devseed -url -oidc -cacert`. If you change a port, also change `listen`, `externalURL` and `oidc.issuer` in the config.
