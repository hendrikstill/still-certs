# still-certs REST API

The REST API serves the web console, the CLI and automation. This reference follows `internal/api/api.go` and the services behind it.

## Conventions

- **Base path:** `/api/v1`. Every path below is relative to the server's external URL.
- **Format:** request and response bodies are JSON (`Content-Type: application/json`). The one exception is the Certificate download.
- **Request bodies** are optional on every endpoint. An empty body counts as `{}`. Unknown fields are ignored, except in `PATCH /settings`. Bodies larger than 1 MiB are truncated, and a truncated body fails to parse.
- **Timestamps** are RFC 3339 in UTC, e.g. `"2027-01-04T09:00:00Z"`.
- **Durations** in Certificate Profiles are Go duration strings, e.g. `"720h"`.
- **IDs** have a type prefix: Grants `grt_…`, EAB Tokens `eab_…`, Machines (ACME Accounts) `acc_…`, deliveries `dlv_…`. Certificates are identified by their serial number in lower-case hex.

### Authentication

Every `/api/v1` endpoint requires an OIDC ID token from the configured identity provider:

```
Authorization: Bearer <OIDC ID token>
```

The token is verified against the configured `oidc.issuer` and its audience must be `oidc.clientID`. The groups claim (`oidc.groupsClaim`, default `groups`) determines the caller's roles:

| Role | Granted when the groups claim contains |
|---|---|
| **Admin** | one of `oidc.adminGroups` |
| **Approver** (IT-Security) | one of `oidc.approverGroups` |
| **Auditor** | one of `oidc.auditorGroups` |
| **Team member** | the `memberGroup` or `adminGroup` of a registered, unarchived **Team** |
| **Team Admin** | the `adminGroup` of a registered, unarchived **Team**. A Team Admin is always a member too. |

The roles are independent of each other, so one user can hold several of them. Team membership is read from the token on every request.

If the `email` claim is present and `email_verified` is not `false`, the address becomes the user's sign-in address. It is used by `GET/PUT /me/notifications` and `POST /notifications/test-mail`.

Missing or invalid tokens are answered with:

```
401 {"error": "authentication required"}
```

If the token carries a group overage (`_claim_names` points the groups claim elsewhere, as Entra ID does for users with too many groups), the response is also `401`. In that case the `error` message tells you to configure the app registration to emit only assigned groups.

**Read access.** Team-scoped data (Teams, Zones, Grants, Machines and Certificates) can be read by members of the owning Team and by every Approver, Auditor and Admin. When a caller cannot read an object, most endpoints return `404` rather than `403`, so the response does not reveal that the object exists.

### Errors

Errors have the shape:

```json
{"error": "grant is approved, not pending"}
```

| Status | Meaning |
|---|---|
| `400` | `"invalid JSON body"`: the body is not valid JSON or does not match the expected types, e.g. an unparsable duration string |
| `401` | Missing or invalid token, or a group overage |
| `403` | The caller's role does not permit the action |
| `404` | The object does not exist or the caller cannot read it |
| `409` | The object's state conflicts with the action (e.g. already revoked, not pending, a duplicate) |
| `422` | Validation failed, or paging parameters are invalid |
| `500` | Unexpected error (`{"error": "internal error"}`) |
| `502` | Only for `POST /notifications/test-mail`, when the mail server rejects the message |

Unknown paths and wrong methods get Go's default plain-text `404`/`405` responses, not JSON.

### Pagination

Paged lists accept these query parameters:

| Parameter | Meaning |
|---|---|
| `limit` | Page size, `1`–`500`, default `100` |
| `cursor` | Opaque cursor taken from the previous page's `next` |

Pages are ordered newest first. The response shape is:

```json
{"items": [ ... ], "next": "eyJrIjoxNzk..."}
```

On the last page, `next` is omitted. An out-of-range `limit` or an unreadable `cursor` returns `422`.

Short reference lists (Teams, Zones, Certificate Profiles, outstanding EAB Tokens) use the same `{"items": [...]}` envelope, but they always return everything in one page and ignore `limit`/`cursor`.

---

## Me

### `GET /api/v1/me`

Returns the caller's identity and roles.

**Who:** any authenticated user.

```json
200
{
  "subject": "alice",
  "teams": ["shop"],
  "adminTeams": [],
  "approver": false,
  "auditor": false,
  "admin": false
}
```

`teams` includes the Teams listed in `adminTeams`.

The Personal Subscription endpoints (`/api/v1/me/notifications`) are documented under [Notifications](#notifications).

---

## Teams

A Team object:

```json
{
  "id": "shop",
  "displayName": "Team Shop",
  "memberGroup": "still-certs-team-shop",
  "adminGroup": "still-certs-team-shop-admins",
  "createdAt": "2027-01-04T09:00:00Z",
  "defaultNotificationAddresses": [
    {"address": "shop-ops@example.corp", "categories": ["decisions", "security", "warnings", "failures"]}
  ],
  "archived": false,
  "orphaned": false,
  "lastMemberSeenAt": "2027-01-04T09:00:00Z"
}
```

- `memberGroup` and `adminGroup` hold exact values of the groups claim, such as an Entra ID object ID or a Keycloak group path.
- `orphaned` is true when no member has signed in for 90 days. If no member has ever signed in, the 90 days count from the Team's creation.
- `GET /teams/{id}` also includes `membersSeen` (`[{"subject", "lastSeenAt"}]`, most recent first) and, if the Team has one, its `webhook` (without the secret).

### `GET /api/v1/teams`

Lists the Teams the caller can read, ordered by ID.

**Who:** any authenticated user. Team members see their own Teams; Approvers, Auditors and Admins see all Teams.

**Response:** `200 {"items": [Team, …]}`

### `POST /api/v1/teams`

Registers a Team.

**Who:** Approver or Admin.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Lower-case letters, digits and dashes, 1–63 characters, starting with a letter or digit |
| `displayName` | string | yes | Human-readable name |
| `memberGroup` | string | yes | Groups-claim value whose holders are members |
| `adminGroup` | string | no | Groups-claim value whose holders are Team Admins. It must differ from `memberGroup`. |

```json
{"id": "shop", "displayName": "Team Shop", "memberGroup": "still-certs-team-shop", "adminGroup": "still-certs-team-shop-admins"}
```

**Response:** `201` with the Team (`id`, `displayName`, `memberGroup`, `adminGroup`, `createdAt`).

**Errors:**

- `409` if the ID already exists, or if one of the groups is already mapped to another Team.
- `422` if validation fails.

### `GET /api/v1/teams/{id}`

Returns one Team with `membersSeen` and `webhook`.

**Who:** readers of the Team.

**Response:** `200` Team.

**Errors:** `404`.

### `PUT /api/v1/teams/{id}`

Changes a Team's display name and group mapping, for example after a directory change.

**Who:** Approver or Admin.

**Body:** same fields as for registration, except `id`, which is taken from the path. All fields are replaced, so omitting `adminGroup` removes it.

**Response:** `200` with the Team (`id`, `displayName`, `memberGroup`, `adminGroup`, `createdAt`).

**Errors:**

- `404` if the Team does not exist.
- `409` if the Team is archived, or a group is already mapped to another Team.
- `422` if validation fails.

### `PUT /api/v1/teams/{id}/notification-addresses`

Replaces the Team's Default Notification Addresses. These prefill new Grant requests; changing them does not affect existing Grants.

**Who:** a Team Admin of the Team, or an Admin.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `addresses` | array | no | Notification Addresses. An empty list clears them. |

Each element of `addresses` takes one of two forms:

- A plain e-mail string, which means all Notification Categories.
- An object `{"address": "...", "categories": [...]}`.

The categories are `decisions`, `security`, `warnings` and `failures`. `security` is always added to every address. When the list is not empty, every category must reach at least one address.

```json
{"addresses": [
  "shop-ops@example.corp",
  {"address": "shop-lead@example.corp", "categories": ["warnings"]}
]}
```

**Response:** `200` with the full Team view. Addresses are lower-cased and their categories are normalized, e.g. `["security", "warnings"]`.

**Errors:**

- `403` if the caller is neither a Team Admin of the Team nor an Admin.
- `404` if the caller cannot read the Team.
- `422` if an address or category is invalid, a category is not covered by any address, or the Team is archived or unregistered.

### `PUT /api/v1/teams/{id}/webhook`

Creates the Team's webhook, or changes its URL and categories.

**Who:** a Team Admin of the Team, or an Admin.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `url` | string | yes | Must be an `https://` URL |
| `categories` | array of string | yes | At least one Notification Category |

```json
{"url": "https://chat.example.corp/hooks/shop", "categories": ["security", "failures"]}
```

**Response:** `200`

```json
{
  "url": "https://chat.example.corp/hooks/shop",
  "categories": ["security", "failures"],
  "createdAt": "2027-01-04T09:00:00Z",
  "secret": "whsec_4c1f…"
}
```

`secret` is returned only in the response that creates the webhook. Later changes keep the existing secret and do not return it.

Deliveries are signed with the `X-Still-Certs-Signature: t=<unix>,v1=<hex>[,v1=<hex>]` header. Each `v1` value is HMAC-SHA256 over `<t>.<body>` with one of the valid secrets. Each delivery also carries the `X-Still-Certs-Event` and `X-Still-Certs-Delivery` headers.

**Errors:**

- `403` if the caller is neither a Team Admin of the Team nor an Admin.
- `404` if the caller cannot read the Team.
- `422` if the URL is not `https://`, a category is unknown or no category is given, or the Team is archived.

### `POST /api/v1/teams/{id}/webhook/rotate`

Issues a new webhook secret. The previous secret also keeps signing deliveries for 24 hours.

**Who:** a Team Admin of the Team, or an Admin.

**Response:** `200` with the webhook, including the new `secret`, `rotatedAt` and `previousSecretExpiresAt`.

**Errors:** `404` if the Team has no webhook or cannot be read; `403`.

### `DELETE /api/v1/teams/{id}/webhook`

Removes the Team's webhook.

**Who:** a Team Admin of the Team, or an Admin.

**Response:** `200` with the Team view (`GET /teams/{id}`).

**Errors:** `404` if the Team has no webhook or cannot be read; `403`.

### `POST /api/v1/teams/{id}/archive`

Retires a Team that no longer owns Zones or pending or active Grants.

**Who:** Approver or Admin.

**Response:** `200` with the Team view, with `"archived": true`.

**Errors:**

- `409` if the Team still owns Zones or pending or active Grants, is already archived, or is not registered. An unknown ID returns `409`, not `404`.

---

## Zones

A Zone object: `{"name": "shop.example.corp", "team": "shop"}`.

### `GET /api/v1/zones`

Lists the Zones of the Teams the caller can read, ordered by name.

**Who:** any authenticated user.

**Response:** `200 {"items": [Zone, …]}`

### `POST /api/v1/zones`

Assigns a Zone to a Team.

**Who:** Approver.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | DNS name. It is lower-cased and must not be a wildcard. |
| `team` | string | yes | ID of a registered, unarchived Team |

```json
{"name": "shop.example.corp", "team": "shop"}
```

**Response:** `201 {"name": "shop.example.corp", "team": "shop"}`

**Errors:**

- `409` if the Zone already belongs to a Team.
- `422` if the name is invalid or a wildcard, the Team is missing, or the Team is unregistered or archived.

---

## Certificate Profiles

A Certificate Profile object:

```json
{
  "name": "web",
  "keyAlgorithms": [{"algorithm": "ECDSA", "minBits": 256}, {"algorithm": "RSA", "minBits": 3072}],
  "certificateLifetime": "720h0m0s",
  "grantLifetime": "8760h0m0s",
  "allowWildcards": false,
  "description": "Internal web services",
  "allowedSuffixes": [],
  "organizations": []
}
```

### `GET /api/v1/profiles`

Lists all Certificate Profiles, ordered by name.

**Who:** any authenticated user.

**Response:** `200 {"items": [Profile, …]}`

### `POST /api/v1/profiles`

Defines a Certificate Profile.

**Who:** Approver.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | Unique name |
| `keyAlgorithms` | array | yes | At least one `{"algorithm": "ECDSA" \| "RSA" \| "Ed25519", "minBits": n}` |
| `certificateLifetime` | duration string | no | Lifetime of issued Certificates. Default `720h` (30 days). |
| `grantLifetime` | duration string | no | How long an approved Grant is valid. Default `8760h` (365 days). |
| `allowWildcards` | bool | no | Whether Grants may contain `*.` names |
| `description` | string | no | Free text |
| `allowedSuffixes` | array of string | no | Restricts Grant names to these domains. Empty means only the Zones apply. |
| `organizations` | array of string | no | Subject Organizations a Grant may choose. If any are listed, a Grant must choose one of them. |

```json
{"name": "shop-web", "keyAlgorithms": [{"algorithm": "ECDSA", "minBits": 256}], "allowedSuffixes": ["shop.example.corp"], "organizations": ["Example Corp"]}
```

**Response:** `201` with the normalized Profile.

**Errors:**

- `400` if a duration string cannot be parsed.
- `409` if the name already exists.
- `422` if the name is missing, no key algorithm is given, an algorithm is unsupported, a lifetime is negative, or a suffix is invalid.

The API offers no endpoint to change or delete a Certificate Profile.

---

## Grants

A Grant object:

```json
{
  "id": "grt_9c2e4b1f0a7d3e5c8b6a1f2d",
  "team": "shop",
  "names": ["www.shop.example.corp", "api.shop.example.corp"],
  "profile": "web",
  "status": "approved",
  "requestedBy": "alice",
  "decidedBy": "ivan",
  "comment": "ok",
  "createdAt": "2027-01-04T09:00:00Z",
  "decidedAt": "2027-01-04T10:00:00Z",
  "approvedAt": "2027-01-04T10:00:00Z",
  "expiresAt": "2028-01-04T10:00:00Z",
  "commonName": "www.shop.example.corp",
  "organization": "Example Corp",
  "notificationAddresses": [
    {"address": "shop-ops@example.corp", "categories": ["decisions", "security", "warnings", "failures"]}
  ],
  "tickets": [{"key": "SHOP-123", "url": "https://jira.example.corp/browse/SHOP-123"}],
  "justification": "Checkout API goes public",
  "machines": 2,
  "lastIssuedAt": "2027-01-05T08:00:00Z"
}
```

- `status` is one of `pending`, `approved`, `rejected`, `revoked` or `expired`. An approved Grant whose `expiresAt` has passed is reported as `expired`.
- `machines` counts the Grant's active Machines.
- `lastIssuedAt` is when the Grant's newest Certificate was issued.
- `tickets[].url` is present only when a ticket system URL template is configured.

### `GET /api/v1/grants`

Lists a page of the Grants the caller can read, newest first.

**Who:** any authenticated user. Non-readers see no Grants.

| Query | Meaning |
|---|---|
| `status` | `pending`, `approved` (not expired), `expired`, `rejected` or `revoked` |
| `team` | Team ID |
| `queue` | Triage queue (see below) |
| `q` | Case-insensitive substring match on names, Team ID, Team display name and ticket keys |
| `limit`, `cursor` | [Pagination](#pagination) |

These are the Triage queues. The thresholds can be changed in the [Settings](#settings) (`triage`); the defaults are shown here.

| Queue | Grants |
|---|---|
| `pending` | Pending |
| `stale` | Pending for at least `staleDays` (3) |
| `ending` | Active and expiring within `endingDays` (30) |
| `wildcard` | Active and containing a wildcard name |
| `unused` | Active, approved at least `unusedDays` (14) ago, with no active Machine |
| `idle` | Active with at least one active Machine, but nothing issued for `idleDays` (90). If nothing was ever issued, the days count from approval. |
| `active` | Approved and not expired |
| `all` | Every Grant |

**Response:** `200 {"items": [Grant, …], "next": "…"}`

**Errors:** `422` if the queue is unknown or the paging parameters are invalid.

### `POST /api/v1/grants`

Requests a Grant. The new Grant is `pending` until an Approver decides on it.

**Who:** a member of the Team named in `team`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `team` | string | yes | ID of the requesting Team |
| `names` | array of string | yes | DNS names. Names are lower-cased and de-duplicated, and every name must lie in a Zone of the Team. Wildcards (`*.`) are allowed only if the Certificate Profile allows them. |
| `profile` | string | yes | Name of the Certificate Profile |
| `commonName` | string | no | Common Name of the Certificate Subject. It must be one of the non-wildcard `names`; the default is the first non-wildcard name. |
| `organization` | string | depends | Required, and must be one of the Profile's `organizations`, if the Profile lists any. Otherwise it must be empty. |
| `notificationAddresses` | array | yes | At least one address, in the same format as the [Team addresses](#put-apiv1teamsidnotification-addresses). Every category must reach an address. |
| `tickets` | array of string | depends | Ticket References. Keys are upper-cased and validated against the configured key pattern. They are required if the ticket system is configured as `required`. |
| `justification` | string | no | Why the Grant is needed, shown to Approvers |

```json
{
  "team": "shop",
  "names": ["www.shop.example.corp", "api.shop.example.corp"],
  "profile": "web",
  "commonName": "api.shop.example.corp",
  "notificationAddresses": ["shop-ops@example.corp"],
  "tickets": ["SHOP-123"],
  "justification": "Checkout API goes public"
}
```

**Response:** `201` with the Grant, `"status": "pending"`.

**Errors:**

- `403` if the caller is not a member of `team`.
- `422` if:
  - there are no names, or a name is invalid;
  - a name lies outside the Team's Zones or the Profile's `allowedSuffixes`;
  - a wildcard is not allowed by the Profile;
  - the Profile is unknown;
  - the Common Name, Organization, addresses or ticket keys are invalid.

### `GET /api/v1/grants/queues`

Counts the Grants the caller can read in each Triage queue, and returns the thresholds in effect.

**Who:** any authenticated user.

```json
200
{
  "counts": {"pending": 4, "stale": 1, "ending": 2, "wildcard": 1, "unused": 0, "idle": 3, "active": 57, "all": 80},
  "thresholds": {"staleDays": 3, "endingDays": 30, "unusedDays": 14, "idleDays": 90}
}
```

### `POST /api/v1/grants/bulk`

Applies one action with a shared comment to several Grants. Each Grant is handled in its own transaction and gets its own audit event.

**Who:** Approver.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `action` | string | yes | `approve`, `reject` or `revoke` |
| `ids` | array of string | yes | Between 1 and 500 Grant IDs |
| `comment` | string | yes | Shared comment. It must not be blank. |
| `revokeCertificates` | bool | no | With `revoke`: also revoke the Grants' Certificates |

```json
{"action": "approve", "ids": ["grt_9c2e…", "grt_41ab…"], "comment": "batch ok"}
```

**Response:** `200` with one result per ID. Each Grant follows the same rules as the single-Grant action, so for example a Grant the caller requested cannot be approved.

```json
{"results": [
  {"id": "grt_9c2e…", "ok": true},
  {"id": "grt_41ab…", "ok": false, "error": "grant is approved, not pending"}
]}
```

**Errors:**

- `403` if the caller is not an Approver.
- `422` if the action is unknown, the comment is blank, or `ids` is empty or has more than 500 entries.

### `POST /api/v1/grants/notice`

"Notify Teams": sends a notice from IT-Security to the Teams of the selected Grants.

The request records one `grant.notice_sent` audit event per active Grant. All events share one notice ID, so each Notification Address that receives Warnings gets a single mail covering all of its selected Grants.

**Who:** Approver.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `ids` | array of string | yes | Between 1 and 500 Grant IDs |
| `subject` | string | yes | One line of at most 200 characters |
| `text` | string | yes | At most 4000 characters |

```json
{"ids": ["grt_9c2e…", "grt_41ab…"], "subject": "Please renew your Grants", "text": "These Grants end soon. Request a Re-approval."}
```

**Response:** `200`. Grants that are not active (approved and unexpired) and unknown IDs are reported as failed.

```json
{"results": [
  {"id": "grt_9c2e…", "ok": true},
  {"id": "grt_41ab…", "ok": false, "error": "only active Grants can be noticed, this one is pending"}
]}
```

**Errors:**

- `403` if the caller is not an Approver.
- `422` if the subject or text is blank or too long, or `ids` has the wrong length.

### `GET /api/v1/grants/{id}`

Returns one Grant.

**Who:** readers of the Grant's Team.

**Response:** `200` Grant.

**Errors:** `404`.

### `PATCH /api/v1/grants/{id}/notification-addresses`

Changes which Notification Categories each of the Grant's existing Notification Addresses receives. The change takes effect immediately.

Adding or removing addresses is not possible here; that requires a Grant Revision.

**Who:** a member of the Grant's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `notificationAddresses` | array | yes | Exactly the Grant's current addresses (in any order), each with its new `categories`. `security` is always kept. |

```json
{"notificationAddresses": [
  {"address": "shop-ops@example.corp", "categories": ["decisions", "failures", "warnings"]},
  {"address": "sec@example.corp", "categories": []}
]}
```

**Response:** `200` with the Grant.

**Errors:**

- `403` if the caller is a reader but not a member of the Team.
- `404` if the caller cannot read the Grant.
- `422` if the set of addresses differs from the current one, a category is unknown, or a category reaches no address.

### `POST /api/v1/grants/{id}/approve`

Approves a pending Grant. Its `expiresAt` is set to now plus the Profile's `grantLifetime`.

**Who:** an Approver who did not request the Grant.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `comment` | string | no | Decision comment |

```json
{"comment": "ok"}
```

**Response:** `200` with the Grant, `"status": "approved"`.

**Errors:**

- `403` if the caller is not an Approver, or requested the Grant.
- `404` if the Grant does not exist.
- `409` if the Grant is not pending.

### `POST /api/v1/grants/{id}/reject`

Rejects a pending Grant.

**Who:** an Approver who did not request the Grant.

**Body:** `{"comment": "use the shared gateway"}` (optional).

**Response:** `200` with the Grant, `"status": "rejected"`.

**Errors:** as for approve.

### `POST /api/v1/grants/{id}/revoke`

Revokes an approved or expired Grant. Revocation always deactivates the Grant's Machines (ACME Accounts); revoking its Certificates is optional.

**Who:** an Approver, or a Team Admin of the Grant's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `revokeCertificates` | bool | no | Also revoke the Grant's unrevoked Certificates, with reason `cessationOfOperation` |
| `comment` | string | no | Recorded in the audit log |

```json
{"revokeCertificates": false, "comment": "service retired"}
```

**Response:** `200` with the Grant, `"status": "revoked"`.

**Errors:**

- `403` if the caller is a reader but neither an Approver nor a Team Admin of the Team.
- `404` if the caller cannot read the Grant.
- `409` if the Grant is pending, rejected or already revoked.

### `GET /api/v1/grants/{id}/activity`

Returns a page of the audit events about the Grant and its Certificates, newest first. The event format is described under [Audit log](#audit-log).

**Who:** readers of the Grant's Team.

**Query:** `limit`, `cursor`.

**Response:** `200 {"items": [Event, …], "next": "…"}`

**Errors:** `404`, and `422` for invalid paging parameters.

The API has no endpoints for Grant Revisions, Re-approvals or Grant Transfers.

---

## EAB Tokens

EAB Tokens bind a new Machine (ACME Account) to a Grant. See [docs/acme.md](acme.md) for how an ACME client uses them.

### `POST /api/v1/grants/{id}/eab-tokens`

Creates a single-use EAB Token for an approved Grant. The token is valid for 24 hours.

**Who:** a member of the Grant's Team. Being an Approver or Admin is not enough.

**Body:** none.

**Response:** `201`. `hmacKey` is base64url without padding and is shown only in this response.

```json
{"keyId": "eab_5d0c7a9e2b4f6a1c3e8d0b2f", "hmacKey": "q8R3…", "expiresAt": "2027-01-05T09:00:00Z"}
```

**Errors:**

- `403` if the caller is not a member of the Grant's Team. Callers who cannot read the Grant also get `403`, not `404`.
- `404` if the Grant does not exist.
- `409` if the Grant is not approved, or has expired.

### `GET /api/v1/grants/{id}/eab-tokens`

Lists the Grant's outstanding EAB Tokens (unused, unexpired and unrevoked), newest first. The HMAC key is never included.

**Who:** readers of the Grant's Team.

```json
200
{"items": [{"keyId": "eab_5d0c…", "createdBy": "alice", "createdAt": "2027-01-04T09:00:00Z", "expiresAt": "2027-01-05T09:00:00Z"}]}
```

**Errors:** `404`.

### `POST /api/v1/grants/{id}/eab-tokens/{keyId}/revoke`

Makes an outstanding EAB Token unusable, for example after it was leaked.

**Who:** an Approver, or a member of the Grant's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `comment` | string | no | Recorded in the audit log |

**Response:** `204 No Content`.

**Errors:**

- `403` if the caller is neither an Approver nor a Team member.
- `404` if the Grant or token does not exist, or the caller cannot read the Grant.
- `409` if the token is already used, expired or revoked.

---

## Machines

A Machine is the user-facing view of an ACME Account:

```json
{
  "id": "acc_7e1b2c3d4e5f6a7b8c9d0e1f",
  "label": "web-01 (Frankfurt)",
  "grantId": "grt_9c2e…",
  "team": "shop",
  "status": "valid",
  "enrolledAt": "2027-01-04T11:00:00Z",
  "enrolledBy": "alice",
  "eabKeyId": "eab_5d0c…",
  "eabCreatedAt": "2027-01-04T09:00:00Z",
  "thumbprint": "Xk3…",
  "jwk": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
  "contact": ["mailto:shop-ops@example.corp"],
  "lastSeenAt": "2027-01-05T08:00:00Z",
  "lastIp": "10.20.30.40",
  "userAgent": "certbot/2.11.0"
}
```

- `status` is `valid` or `deactivated`.
- `enrolledBy` is the user who created the EAB Token.
- `jwk` is the account's public key.

### `GET /api/v1/machines`

Lists a page of the Machines the caller can read, newest enrollment first.

**Who:** any authenticated user.

**Query:**

- `grant`: Grant ID.
- `team`: Team ID.
- `limit`, `cursor`: see [Pagination](#pagination).

**Response:** `200 {"items": [Machine, …], "next": "…"}` (without `certificates`).

### `GET /api/v1/machines/{id}`

Returns one Machine with its Certificate history, newest first, in `certificates`. The entries have the same shape as in `GET /certificates`, without `team`.

**Who:** readers of the Machine's Team.

**Errors:** `404`.

### `PATCH /api/v1/machines/{id}`

Sets the Machine's free-text label.

**Who:** a member of the Machine's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `label` | string | no | At most 200 characters, trimmed. Empty clears the label. |

**Response:** `200` Machine.

**Errors:**

- `403` if the caller is a reader but not a member.
- `404`.
- `422` if the label is too long.

### `POST /api/v1/machines/{id}/deactivate`

Stops a Machine from ordering Certificates, and optionally revokes its Certificates.

**Who:** an Approver, or a member of the Machine's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `revokeCertificates` | bool | no | Also revoke the Machine's unrevoked Certificates, with reason `cessationOfOperation` |
| `comment` | string | no | Recorded in the audit log |

```json
{"revokeCertificates": true, "comment": "host decommissioned"}
```

**Response:** `200` Machine, `"status": "deactivated"`.

**Errors:**

- `403`.
- `404`.
- `409` if the Machine is already deactivated.

---

## Certificates

A Certificate in lists:

```json
{
  "serial": "4f1a9c0e7b2d…",
  "grantId": "grt_9c2e…",
  "accountId": "acc_7e1b…",
  "names": ["www.shop.example.corp"],
  "notBefore": "2027-01-04T11:00:00Z",
  "notAfter": "2027-02-03T11:00:00Z",
  "team": "shop"
}
```

Revoked Certificates also carry `revokedAt` and `reason`, an RFC 5280 reason name.

### `GET /api/v1/certificates`

Lists a page of the Certificates the caller can read, most recently issued first.

**Who:** any authenticated user.

**Query:**

- `grant`: Grant ID.
- `machine`: Machine (ACME Account) ID.
- `team`: Team ID.
- `limit`, `cursor`: see [Pagination](#pagination).

**Response:** `200 {"items": [Certificate, …], "next": "…"}`

### `GET /api/v1/certificates/{serial}`

Returns everything needed to verify an issued Certificate. The serial is matched case-insensitively.

**Who:** readers of the Certificate's Team.

```json
200
{
  "serial": "4f1a9c0e7b2d…",
  "grantId": "grt_9c2e…",
  "accountId": "acc_7e1b…",
  "names": ["www.shop.example.corp"],
  "notBefore": "2027-01-04T11:00:00Z",
  "notAfter": "2027-02-03T11:00:00Z",
  "status": "valid",
  "subject": "CN=www.shop.example.corp,O=Example Corp",
  "issuer": "CN=Example Corp Issuing CA",
  "keyAlgorithm": "ECDSA P-256",
  "signatureAlgorithm": "ECDSA-SHA256",
  "keyUsages": ["digitalSignature"],
  "extKeyUsages": ["serverAuth"],
  "sha256": "9b1d…",
  "crlUrls": ["https://certs.example.corp/crl"],
  "issuerUrls": ["https://certs.example.corp/ca/issuing.pem"],
  "team": "shop",
  "profile": "web",
  "issuance": {
    "accountId": "acc_7e1b…",
    "orderId": "…",
    "orderCreatedAt": "2027-01-04T10:59:58Z",
    "issuedAt": "2027-01-04T11:00:00Z",
    "renewalOf": "3e0b…",
    "sourceIp": "10.20.30.40",
    "userAgent": "certbot/2.11.0",
    "authorizedBy": "ivan"
  }
}
```

- `status` is `valid`, `expired` or `revoked`.
- `issuance.renewalOf` and `issuance.replacedBy` link the Certificate to its predecessor and successor Renewals, when they exist.
- `issuance.authorizedBy` is the Approver who decided on the Grant.

**Errors:** `404`.

### `GET /api/v1/certificates/{serial}/download`

Downloads the Certificate as a file.

This route is registered without the generic JSON wrapper, but it performs the same Bearer-token authentication itself. A missing or invalid token gets the usual `401` JSON. Errors are JSON; a successful response is the file, with `Content-Disposition: attachment; filename="…"`.

**Who:** readers of the Certificate's Team.

| `format` | Content | `Content-Type` | Filename |
|---|---|---|---|
| `pem` (default) | Leaf certificate | `application/x-pem-file` | `<serial>.pem` |
| `fullchain` | Leaf + Issuing CA | `application/x-pem-file` | `<serial>-fullchain.pem` |
| `chain` | Issuing CA + Root CA | `application/x-pem-file` | `ca-chain.pem` |
| `p7b` | Leaf + Issuing CA + Root CA, PKCS #7 (DER) | `application/x-pkcs7-certificates` | `<serial>.p7b` |

If no Root CA certificate is configured, `chain` and `p7b` contain no Root CA.

**Errors:**

- `404`.
- `422` if the format is unknown.

### `POST /api/v1/certificates/{serial}/revoke`

Revokes a Certificate. It appears on the CRL from then on.

**Who:** an Approver, or a member of the Certificate's Team.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `reason` | string | no | RFC 5280 reason name: `unspecified` (default), `keyCompromise`, `cACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold`, `privilegeWithdrawn` or `aACompromise` |

```json
{"reason": "keyCompromise"}
```

**Response:** `200` Certificate with `revokedAt` and `reason`.

**Errors:**

- `403` if the caller is neither an Approver nor a member of the Team. Callers who cannot read the Certificate also get `403`, not `404`.
- `404` if the serial does not exist.
- `409` if the Certificate is already revoked.
- `422` if the reason is unknown.

---

## Notifications

### `GET /api/v1/notifications/deliveries`

Lists a page of notification deliveries (e-mails and webhook calls), newest first. The rendered message is never shown.

**Who:** Admin or Auditor.

**Query:**

- `status`: `pending`, `sent` or `failed`.
- `limit`, `cursor`: see [Pagination](#pagination).

```json
200
{"items": [{
  "id": "dlv_0a1b2c3d4e5f6a7b8c9d0e1f",
  "eventSeq": 42,
  "channel": "email",
  "recipient": "shop-ops@example.corp",
  "category": "decisions",
  "subject": "Grant approved: www.shop.example.corp",
  "grantId": "grt_9c2e…",
  "status": "failed",
  "attempts": 5,
  "lastError": "dial tcp: connection refused",
  "createdAt": "2027-01-04T10:00:00Z"
}]}
```

`channel` is `email` or `webhook`. `sentAt` is set once the delivery has been sent.

**Errors:**

- `403`.
- `422` if the status or paging parameters are invalid.

### `POST /api/v1/notifications/deliveries/{id}/resend`

Queues a failed delivery again, as if it were new: the backoff starts over, and so does the 24 hours before it is given up.

**Who:** Admin.

**Body:** none.

**Response:** `200 {}`

**Errors:**

- `403`.
- `404`.
- `409` if the delivery is not `failed`.

### `POST /api/v1/notifications/test-mail`

Sends a test mail immediately, so the Admin sees the mail server's answer.

**Who:** Admin.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `to` | string | no | Recipient. It defaults to the caller's sign-in e-mail. |

**Response:** `200 {"to": "ops@example.corp"}`

**Errors:**

- `403`.
- `409` if SMTP is not configured.
- `422` if the address is invalid.
- `502 {"error": "test mail failed: …"}` if the mail server rejected the message.

### `GET /api/v1/me/notifications`

Returns the caller's Personal Subscription.

**Who:** any authenticated user.

```json
200
{
  "email": "alice@example.corp",
  "teams": [],
  "categories": {"decisions": "daily", "security": "immediate", "warnings": "daily", "failures": "daily"},
  "timeZone": "",
  "default": true
}
```

- `default` is true until the user saves their own subscription.
- By default, Approvers get a daily Digest with Security sent immediately; everyone else gets `off` for all categories.
- An empty `teams` list means every Team the user can read.
- An empty `timeZone` means the configured default time zone.

### `PUT /api/v1/me/notifications`

Saves the caller's Personal Subscription.

**Who:** any authenticated user whose token carries an e-mail address.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `categories` | object | no | Category → rhythm. The categories are `decisions`, `security`, `warnings` and `failures`; the rhythms are `immediate`, `daily`, `weekly` and `off`. Categories left out are `off`. |
| `teams` | array of string | no | Restrict the subscription to these Teams. They must be readable and active. Empty means all readable Teams. |
| `timeZone` | string | no | IANA time zone for Digests, e.g. `Europe/Berlin` |

```json
{"teams": ["shop"], "categories": {"security": "immediate", "warnings": "weekly"}, "timeZone": "Europe/Berlin"}
```

**Response:** `200` with the saved subscription (`"default": false`).

**Errors:**

- `422` if the token has no e-mail address, a category, rhythm or time zone is unknown, or a Team is unreadable or archived.

A Personal Subscription stops delivering after 7 days without a sign-in, and resumes at the next sign-in.

---

## Settings

Operational settings come from the config file, else from the console (stored in the database), else from their defaults. A setting present in the config file is locked in the console. `console.settingsReadOnly` locks all settings.

The keys are:

| Key | Value |
|---|---|
| `smtp` | `{"host", "port", "username", "from", "password"}`. `host` and `from` are required. |
| `itSecurityMailbox` | E-mail address |
| `timeZone` | IANA time zone. Default `UTC`. |
| `webhooks` | Global webhooks, a list of `[{"name", "url", "categories", "secret"}]`. Each entry needs a unique name, an http(s) URL, a secret and at least one category. |
| `tickets` | `{"system", "urlTemplate", "keyPattern", "required"}`. `urlTemplate` must contain `{key}`. |
| `triage` | `{"staleDays", "endingDays", "unusedDays", "idleDays"}`. Each value is 0–3650; `0` means the default. |

### `GET /api/v1/settings`

Returns every setting with its source. Secrets are reported only as set or not set (`passwordSet`, `secretSet`).

**Who:** Admin or Auditor.

```json
200
{
  "readOnly": false,
  "settings": {
    "itSecurityMailbox": {"source": "console", "locked": false, "value": "itsec@example.corp"},
    "timeZone": {"source": "default", "locked": false, "value": "UTC"},
    "smtp": {"source": "file", "locked": true, "value": {"host": "mail.example.corp", "port": 25, "username": "", "from": "certs@example.corp", "passwordSet": true}},
    "webhooks": {"source": "default", "locked": false, "value": []},
    "tickets": {"source": "default", "locked": false, "value": {"system": "", "urlTemplate": "", "keyPattern": "", "required": false}},
    "triage": {"source": "default", "locked": false, "value": {"staleDays": 3, "endingDays": 30, "unusedDays": 14, "idleDays": 90}}
  }
}
```

`source` is `file`, `console` or `default`.

**Errors:** `403`.

### `PATCH /api/v1/settings`

Changes settings in the console. The changes take effect immediately and are audited as `settings.changed`.

**Who:** Admin.

**Body:** an object whose keys are setting keys.

- Each key replaces the whole setting.
- `null` resets the setting to its default.
- An omitted `smtp.password` or webhook `secret` keeps the current one. Webhook secrets are matched by `name`.
- Unknown fields inside a setting value are rejected.

```json
{"itSecurityMailbox": "itsec@example.corp", "triage": {"staleDays": 5}}
```

**Response:** `200` with the same view as `GET /settings`.

**Errors:**

- `403` if the caller is not an Admin.
- `409` if settings are read-only, or a given setting is set in the config file.
- `422` if no settings are given, a key is unknown, or a value is invalid.

### `GET /api/v1/settings/export`

Returns the effective settings as config-file YAML, without secrets.

**Who:** Admin or Auditor.

```json
200
{"yaml": "# Settings exported from the still-certs console. …\nnotifications:\n  itSecurityMailbox: itsec@example.corp\n  …"}
```

**Errors:** `403`.

---

## Audit log

The audit log is append-only and hash-chained. An Event:

```json
{
  "seq": 128,
  "time": "2027-01-04T10:00:00.123456789Z",
  "actor": "user:ivan",
  "action": "grant.approved",
  "subject": "grant:grt_9c2e…",
  "details": {"comment": "ok"}
}
```

- `actor` is `user:<subject>` or `acme-account:<id>`.
- `subject` names the affected object, e.g. `grant:…`, `certificate:…`, `team:…`, `zone:…`, `profile:…` or `settings`.

### `GET /api/v1/audit`

Lists a page of all audit events, newest first (by `seq`).

**Who:** Auditor, Approver or Admin.

**Query:** `limit`, `cursor`.

**Response:** `200 {"items": [Event, …], "next": "…"}`

**Errors:** `403`, and `422` for invalid paging parameters.

### `GET /api/v1/audit/verify`

Recomputes the hash chain.

**Who:** Auditor, Approver or Admin.

```json
200
{"valid": true, "events": 1284}
```

If the chain is broken, `valid` is `false` and `firstInvalidSeq` names the first event that does not match.

**Errors:** `403`.

---

## Public endpoints

These endpoints are outside `/api/v1` and need no authentication.

### `GET /healthz`

Liveness check.

**Response:** `200` with the plain-text body `ok`.

### `GET /crl`

Returns a freshly signed CRL of the Issuing CA. It lists every revoked Certificate that has not yet expired.

**Response:** `200`, `Content-Type: application/pkix-crl`, DER body. Issued Certificates point to this URL in their CRL distribution point.

### `GET /ca/root.pem`

Returns the Root CA certificate.

**Response:** `200`, `Content-Type: application/x-pem-file`.

If no Root CA certificate is configured (`ca.rootCertFile` unset in import mode), the response is a plain-text `404`.

### `GET /ca/issuing.pem`

Returns the Issuing CA certificate.

**Response:** `200`, `Content-Type: application/x-pem-file`. Issued Certificates point to this URL in their Authority Information Access extension.

### ACME (`/acme/`)

Machines obtain Certificates over ACME (RFC 8555) with External Account Binding. The directory is at `/acme/directory`. The protocol is documented in [docs/acme.md](acme.md).
