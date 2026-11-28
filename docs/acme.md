# ACME client guide

Workloads get Certificates from still-certs through standard ACME (RFC 8555). This guide shows how to enroll a workload, which is called a **Machine**, with certbot, lego, cert-manager and Traefik.

## How it differs from Let's Encrypt

- **External Account Binding (EAB) is mandatory.** Every ACME Account is registered with a single-use **EAB Token**. The token binds the account to exactly one **Grant**.
- **No challenges.** The approved Grant is the proof of control ([ADR 0003](adr/0003-grant-is-proof-of-control.md)). Authorizations for names the Grant covers are already valid, and orders are immediately `ready`. Some clients insist on a challenge type being configured; it is never used.
- **Only names of the Grant.** An order may request any subset of the Grant's names. Names outside the Grant or outside the Team's Zones are rejected with `rejectedIdentifier`.
- **The Certificate Profile decides the key.** The CSR's key algorithm and size must be allowed by the Grant's Certificate Profile. The CSR's DNS names must equal the order's names exactly. Other violations are rejected with `badCSR`. All rejections are audited, and the Team is notified at most once per Machine per 24 hours.
- **The Subject is set by the Grant.** The CSR's Common Name is ignored. The Certificate uses the Grant's Common Name if it was ordered, otherwise the first ordered name, plus the Grant's Organization. Every name is a SAN.
- **Lifetime comes from the Profile** (default 30 days). Renew at two thirds of the lifetime. still-certs warns the Team if a Machine hasn't renewed by then.

## Endpoints

| | URL |
|---|---|
| ACME directory | `https://<externalURL>/acme/directory` |
| Issuing CA | `https://<externalURL>/ca/issuing.pem` |
| Root CA | `https://<externalURL>/ca/root.pem` |
| CRL | `https://<externalURL>/crl` |

Certificates are returned with the Issuing CA as a chain. Install the **Root CA** in the trust stores of clients that connect to your workloads.

If still-certs itself is served with a certificate from the internal hierarchy, the ACME client must trust that root too. See the per-client notes below.

## 1. Get an EAB Token

1. In the console, open your approved Grant and choose **Create EAB Token**. Any member of the Grant's Team can do this. The API equivalent is `POST /api/v1/grants/{id}/eab-tokens`.
2. Copy the **Key ID** (`eab_…`) and the **HMAC key** (base64url). The HMAC key is shown once.

The token:

- is valid for 24 hours,
- works for exactly one account registration,
- can be revoked from the Grant page while unused.

The Grant's Notification Addresses are told when a token is created and when a Machine enrolls.

Use one token per workload. Every Machine is a separate ACME Account and can be labeled, inspected and deactivated on its own.

## 2. Configure the client

The examples use `https://certs.example.corp` and the Grant names `shop.example.corp` and `www.shop.example.corp`.

### certbot (RHEL, nginx)

```sh
certbot certonly --nginx \
  --server https://certs.example.corp/acme/directory \
  --eab-kid eab_XXXXXXXX --eab-hmac-key YYYYYYYY \
  --key-type ecdsa --elliptic-curve secp256r1 \
  -m team-shop@example.corp --agree-tos --no-eff-email \
  -d shop.example.corp -d www.shop.example.corp
```

- The EAB values are needed only for the first registration. certbot stores the account, and `certbot renew` (the systemd timer) renews from then on.
- certbot always runs an authenticator (`--nginx`, `--webroot` or `--standalone`), but still-certs never sends a challenge.
- If the ACME endpoint uses an internal certificate, set `REQUESTS_CA_BUNDLE=/etc/pki/ca-trust/source/anchors/corp-root.pem`, or add the root to the system trust with `update-ca-trust`.

### lego

lego v5:

```sh
lego run --server https://certs.example.corp/acme/directory \
  --eab --eab.kid eab_XXXXXXXX --eab.hmac YYYYYYYY \
  --email team-shop@example.corp --accept-tos \
  --key-type EC256 --http --http.webroot /var/www/html \
  -d shop.example.corp -d www.shop.example.corp
```

lego v4 takes the options before the command and names the EAB flags `--kid` and `--hmac`:

```sh
lego --server https://certs.example.corp/acme/directory \
  --eab --kid eab_XXXXXXXX --hmac YYYYYYYY \
  --email team-shop@example.corp --accept-tos \
  --key-type ec256 --http --http.webroot /var/www/html \
  -d shop.example.corp -d www.shop.example.corp run
```

To trust an internal ACME endpoint, set `LEGO_CA_CERTIFICATES=/path/to/root.pem`.

### cert-manager (Kubernetes)

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: still-certs-eab
  namespace: cert-manager
stringData:
  secret: YYYYYYYY            # the HMAC key
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: still-certs
spec:
  acme:
    server: https://certs.example.corp/acme/directory
    email: team-shop@example.corp
    # caBundle: <base64 PEM of the root>   # if the ACME endpoint uses an internal certificate
    privateKeySecretRef:
      name: still-certs-account-key
    externalAccountBinding:
      keyID: eab_XXXXXXXX
      keySecretRef:
        name: still-certs-eab
        key: secret
    solvers:
      - http01:                  # required by cert-manager, never used by still-certs
          ingress: {}
```

Then request Certificates as usual:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: shop
spec:
  secretName: shop-tls
  issuerRef: { name: still-certs, kind: ClusterIssuer }
  dnsNames: [shop.example.corp, www.shop.example.corp]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
```

One issuer is one ACME Account, so one Machine bound to one Grant. If a cluster serves names from several Grants, create one issuer, and one EAB Token, per Grant.

### Traefik

```yaml
# traefik.yml (static configuration)
certificatesResolvers:
  stillcerts:
    acme:
      caServer: https://certs.example.corp/acme/directory
      email: team-shop@example.corp
      storage: /data/acme.json
      keyType: EC256
      eab:
        kid: eab_XXXXXXXX
        hmacEncoded: YYYYYYYY
      # caCertificates: [/etc/traefik/corp-root.pem]   # if the ACME endpoint uses an internal certificate
      httpChallenge:             # required by Traefik, never used by still-certs
        entryPoint: web
```

Use it on a router with `tls.certResolver: stillcerts` and the Grant's names in the rule or in `tls.domains`.

## Renewal and key rotation

- A **Renewal** is a new Certificate for the same set of names on the same Machine. The console links it to its predecessor.
- Let the client create a fresh key on each renewal: certbot does this by default, and cert-manager does with `rotationPolicy: Always`.
- **Account key rollover** (`keyChange`) is supported, so you can rotate the account key without enrolling again.

## Revocation

- A client can revoke its own Certificates through ACME `revokeCert`, for example `certbot revoke --cert-name shop`.
- Team members and IT-Security can revoke Certificates in the console.
- Revoked Certificates appear in the next CRL at `/crl`.

## When issuance stops

| Symptom | Cause |
|---|---|
| `unauthorized: grant … is expired / revoked` | The Grant ended. Request a new Grant. |
| `unauthorized: account is deactivated` | The Machine was deactivated, or its Grant was revoked. Enroll again with a new EAB Token under an active Grant. |
| `rejectedIdentifier: … is not covered by grant` | The order contains a name that is not in the Grant. |
| `rejectedIdentifier: … is outside the Zones of team` | The Zone was reassigned. Ask IT-Security. |
| `badCSR: key … is not allowed by profile` | Use a key algorithm and size the Profile allows (see the Grant's Profile in the console). |
| `badCSR: CSR names … do not match the order identifiers` | The CSR must list exactly the ordered names. |
| `unauthorized: EAB token has already been used / has been revoked / has expired` | Create a new EAB Token. |
| `unauthorized: invalid external account binding` / `unknown EAB key id` | Key ID or HMAC key mistyped. The HMAC key is base64url, so copy it unchanged. |
