---
labels: [ready-for-agent]
---

# still-certs v1: governed internal TLS certificates

## Problem Statement

Corporate workloads, such as nginx on RHEL 9/10 VMs and Traefik gateways on Kubernetes, need TLS certificates from the corporate trust hierarchy. Today these are obtained by hand. Nobody can reliably say who owns which name or who approved it, or whether a certificate meets corporate requirements on algorithms, key sizes and lifetimes. Renewals are manual and error-prone, expiries cause outages, and there is no tamper-evident record of who did what.

IT-Security needs to control *which Team may hold certificates for which names, under which rules*. Teams want certificates issued and rotated automatically, without filing a ticket for every renewal.

## Solution

still-certs is a single self-contained binary that runs as a systemd service on RHEL or as a container on Kubernetes. It operates an **Internal CA** and exposes an ACME endpoint, so standard clients (certbot, cert-manager, Traefik) obtain and renew **Certificates** with no custom agents.

The core flow:

1. A **Team** requests a **Grant** for DNS names inside its **Zones**, under a **Certificate Profile**.
2. An **Approver** from IT-Security approves the Grant once.
3. The Team creates a single-use **EAB Token** per workload.
4. The workload registers an **ACME Account** with that token, which binds the account to exactly one Grant.
5. From then on, every issuance and renewal within the Grant happens automatically, enforced by the Profile.

Everything is recorded in an append-only, hash-chained audit log that streams to **Audit Sinks**. Users sign in via OIDC and use a web UI, a CLI, a REST API or an MCP server.

## User Stories

### Authentication and roles

1. As any user, I want to sign in with the corporate OIDC provider, so that I don't need another password.
2. As an Admin, I want roles (Team member, Team Admin, Approver, Auditor, Admin) derived from OIDC group membership, so that access is managed in the existing identity system.
3. As an Admin, I want Entra ID and Keycloak supported as OIDC providers, with setup guides for both, so that still-certs fits our directory.
4. As a user, I want my Team memberships read live from my token, so that leaving a group immediately removes my access.
5. As an Admin, I want the OIDC issuer, the Approver, Auditor and Admin groups, and the CA setup defined in a config file and environment variables, so that deployments are reproducible and GitOps-friendly.
6. As an Auditor, I want read-only access to all Teams, Grants, Certificates and audit records, so that I can review compliance without being able to change anything.

### Certificate authority setup

7. As an Admin, I want to import an Issuing CA signed by the existing corporate Root CA, so that issued Certificates are already trusted everywhere.
8. As an Admin, I want the option to have still-certs create a new Root CA and Issuing CA, so that I can run it where no corporate root exists.
9. As an Admin, I want a new Root CA's private key exported for offline storage and not kept online, so that a compromise of the service doesn't compromise the root.
10. As an Admin, I want the Issuing CA private key encrypted at rest, with the decryption key supplied at startup (env var, file, systemd-creds or a Kubernetes Secret), so that a stolen database or disk doesn't leak the key.
11. As a relying party, I want still-certs to publish a CRL at a URL embedded in every Certificate, so that I can reject revoked Certificates.

### Teams

6a. As an Approver or Admin, I want to register a Team with a display name, its member group and an optional Team Admin group, each given as the exact value the identity provider puts in the token (an Entra ID object ID or a Keycloak group path), so that Teams map to the existing AD groups (ADR 0004).
6b. As an Approver, I want to see which users have signed in as members of a Team ("members seen"), so that a wrong group value is noticed.
6c. As an Approver, I want to archive a Team that no longer has Zones or active Grants, never delete it, so that history stays resolvable.
6d. As an Approver, I want a Team flagged as orphaned when no member has signed in for 90 days, so that I can find Teams whose Machines renew unattended.
6e. As a Team Admin, I want to maintain my Team's Default Notification Addresses and their Notification Categories, so that new Grant requests are prefilled correctly. Changing them does not affect existing Grants.
6f. As a user, I want sign-in refused with a clear message when Entra ID sends a group overage claim instead of my groups, so that I'm not silently missing Teams.

### Zones

12. As an Approver, I want to assign DNS Zones to registered Teams, so that each Team can only request names it legitimately owns.
13. As an Approver, I want a Team to own multiple Zones, so that teams with several domains are supported.
14. As an Approver, I want a name to belong to its most specific Zone, so that `shop.corp` owned by Team Shop takes precedence over `corp` owned by Team Infra.
15. As an Approver, I want assigning a Zone to a second Team rejected, so that ownership is never ambiguous.
16. As a Team member, I want to see my Team's Zones, so that I know which names I can request.

### Certificate Profiles

17. As an Approver, I want to define Certificate Profiles (description, allowed key algorithms and sizes, signature algorithms, Certificate lifetime, Grant lifetime, whether wildcards are allowed, name constraints as allowed name suffixes, allowed Subject Organizations), so that corporate rules are enforced by the machine.
18. As an Approver, I want a default Certificate lifetime of 30 days and a default Grant lifetime of 12 months, so that sensible values apply when unspecified.
19. As an Approver, I want Profiles versioned immutably, so that it's always clear which rules applied to a given Certificate.
20. As an Approver, I want a tightened Profile Version to apply immediately to new Grants and only after a grace period (default 60 days) to existing Grants, so that renewals don't break across the fleet overnight.
21. As a Team member, I want to be notified when a Profile change affects my Grants, so that I can update clients before the grace period ends.
22. As a Team member, I want a CSR that violates the Profile rejected with a clear reason, so that I can fix my client configuration.
22a. As an Approver, I want removing an allowed Organization from a Profile treated as tightening, so that it follows the same grace period as other tightened rules.
22b. As an Approver editing a Profile, I want to see a diff against the current version that flags tightening changes and asks for the grace period, so that I understand the impact before saving.

### Grants

23. As a Team member, I want to request a Grant for a set of DNS names in my Team's Zones under a chosen Profile, so that my workloads can obtain Certificates.
23a. As a Team member, I want to choose the Certificate Subject of my Grant (Common Name from the Grant's non-wildcard names, Organization from the Profile's allowed Organizations), so that issued Certificates carry the right identity. Every Grant name is also a SAN.
23a1. As a Team member, I want to give a justification for every Grant request and Revision, so that the Approver understands why it is needed.
23b. As a Team member, I want to give one or more Notification Addresses per Grant (at least one, prefilled with my Team's Default Notification Addresses), each subscribed to Notification Categories (Decisions, Security, Warnings, Failures), so that the right people hear about approvals, expiry, failed renewals and revocations. Security cannot be unsubscribed, and every category must reach at least one address.
23b1. As a Team member, I want to change an address's categories immediately, without approval, while adding or removing an address goes through a Grant Revision, so that routing tweaks are cheap and the recipient list stays governed.
23c. As a Team member, I want to link one or more ticket keys (e.g. Jira `SHOP-123`) to a Grant, shown as deep links in the UI, so that approvers and auditors can trace the request to its change ticket.
23d. As a Team member, I want every name checked live while I type the request (valid DNS name, in a Zone of my Team, wildcard allowed by the Profile, suffix constraint, duplicates, already covered by another active Grant), so that I fix problems before submitting.
24. As a Team member, I want a Grant request for names outside my Team's Zones rejected immediately, so that I don't wait for an approval that can't happen.
25. As a Team member, I want to request wildcard names only when the Profile allows wildcards, so that IT-Security's policy is respected.
26. As a Team member, I want to mark a Grant as "requires HTTP-01", so that issuance also checks that the workload actually serves the name, where still-certs can reach it.
27. As an Approver, I want to see pending Grant requests with their names, Profile, wildcard flag and HTTP-01 setting, so that I can decide quickly.
28. As an Approver, I want to approve or reject a Grant with a comment, so that the decision and its reason are recorded.
28a. As an Approver, I want the Grants page as a Triage inbox of work queues with counts, so that I work through what needs attention among thousands of Grants. The queues are: Decide (Pending; Waiting > 3 days), Review (Ending within 30 days; Active wildcards), Clean up (Never enrolled: approved > 14 days ago and no active Machine; Idle: an active Machine but no issuance for 90 days, counted from approval if it never issued) and Browse (All active; Everything). The queues are computed and paged by the server; each row shows its signals (wildcard, ending, never enrolled, idle, waiting). Each queue can be filtered by name, Team or ticket key. Team members keep the plain Grants list.
28b. As an Approver, I want to approve, reject or revoke selected Grants in bulk with one shared mandatory comment, so that routine decisions don't take one click per Grant. Bulk approval first lists every name with wildcards highlighted; bulk revocation is confirmed by typing the number of Grants and can also revoke the Grants' active certificates. One bulk action covers at most 500 Grants. Each Grant gets its own audit event. The action is applied to every Grant that allows it, and the Grants that failed are reported with the reason.
28c. As an Approver, I want to send a notice to the Teams of selected Grants ("Notify Teams"), so that I can ask them to renew, enroll or clean up. The Approver selects active Grants in the Triage inbox (at most the bulk limit) and writes a subject and a free text, prefilled from a template for the current queue. Every Notification Address in category Warnings gets one mail listing all its selected Grants with links; Team and global webhooks with Warnings get one event per Grant. IT-Security's mailbox and Personal Subscriptions are not notified. Each Grant gets its own `grant.notice_sent` audit event carrying the subject and text; Grants that are not active are skipped and reported.
29. As a Team member, I want to be notified (email and webhook) when my Grant is approved or rejected, so that I can proceed.
30. As an Approver, I want to be notified when a Grant request or Revision is waiting, with waiting requests repeated in my daily Digest with their age, and escalated to the IT-Security mailbox after 3 working days, so that requests don't stall.
31. As a Team member, I want every change to a Grant (names, Profile, Certificate Subject, Notification Addresses, ticket keys) to create a Grant Revision that requires approval, while the current Grant stays valid, so that changes never cause downtime and are always reviewed.
32. As a Team member, I want names that a pending Revision removes to stop being issued at once, to be removed for good when the Revision is approved, and to be restored if it is rejected, so that reducing scope takes effect without waiting.
32a. As a Team member removing names, I want to choose whether Certificates covering them are revoked when the Revision is approved (default: revoke), so that I control disruption. At least one name must remain.
32b. As a Team member, I want a Grant to have at most one pending Revision, which any member of my Team can withdraw, so that changes don't pile up.
32c. As an Approver, I want to see a Revision as a diff against the current Grant and only approve or reject it, never approve my own, so that the review is clear and four-eyes holds.
32d. As a Team member, I want approving a Revision to restart the Grant's lifetime, so that a reviewed Grant gets a fresh term.
32e. As a Team member changing the Profile, I want a warning listing Machines whose recent CSRs would violate the new Profile, so that I don't break renewals unknowingly.
32f. As an operator, I want an order for names that are only in a pending Revision rejected with a clear ACME error, so that I know approval is still outstanding.
32g. As an Auditor, I want a Grant to keep its ID across Revisions with numbered revisions, and every Certificate to record the revision it was issued under, so that I know exactly which approval covered it.
33. As a Team member, I want warnings 30 and 7 days before my Grant expires, so that I can get it re-approved in time.
34. As an Approver, I want to start a Re-approval (a Revision without changes) for an expiring Grant in one click, so that the yearly review is cheap.
35. As a Team member, I want issuance under an expired Grant refused, so that abandoned services stop getting Certificates.
35a. As an Approver, I want to see when a Grant was decided and when it was revoked, so that its history is clear at a glance.
35b. As a Grant reader, I want the Grant's activity (requests, decisions, Revisions, enrollments, issuances, revocations), so that I can follow what happened to it.

### Grant Transfer

35c. As an Approver, I want to transfer a Grant to another Team, with a mandatory comment, when all its names lie in the receiving Team's Zones, so that reorganisations don't force re-enrollment (ADR 0005).
35d. As an Approver, I want to move a Zone together with its Grants to another Team, so that a whole domain changes owner in one step.
35e. As an Approver transferring a Grant, I want to keep or edit its Notification Addresses, so that the new owner receives notifications.
35f. As a Team member, I want a transferred Grant to keep its ID, ACME Accounts, Certificates and lifetime, so that renewals continue without interruption. Its pending Revision is withdrawn and unused EAB Tokens are invalidated.
35g. As a member of the old Team, I lose access to a transferred Grant, and members of the new Team see its full history.

### Workload enrollment (ACME)

36. As a Team member, I want to create a single-use EAB Token for a Grant with a short TTL (default 24h), so that I can enroll one workload securely.
37. As an operator, I want to configure certbot on a RHEL VM with the still-certs ACME directory URL and an EAB Token, so that nginx gets Certificates with standard tooling.
38. As an operator, I want to configure a cert-manager ACME Issuer with the EAB Token stored in a Kubernetes Secret, so that Kubernetes workloads get Certificates with standard tooling.
39. As an operator, I want to configure a Traefik certificate resolver with EAB, so that Traefik gets Certificates directly.
40. As a Team member, I want an EAB Token to become unusable after one registration or once its TTL expires, so that a leaked token is of limited value.
40a. As a Team member, Team Admin or Approver, I want to see a Grant's unused EAB Tokens with who created them and when, and revoke one with a comment, so that a lost or leaked token can be invalidated before it expires.
41. As a Team member, I want each ACME Account bound to exactly one Grant, so that a compromised workload can only obtain names from that Grant.
42. As a Team member, I want to list my Team's Machines (the user-facing name for ACME Accounts) and see which Grant each belongs to and when it last ordered, so that I know what's enrolled.
42a. As a Team member, I want to give a Machine a free-text label, so that I recognise it.
43. As a Team member or Approver, I want to deactivate a single Machine, optionally revoking its Certificates, so that a decommissioned or compromised workload can't obtain Certificates.
44. As an operator, I want ACME account key rollover supported, so that I can rotate the account key without re-enrolling.
44a. As a Team member, I want to see a Machine's public account key (JWK) and its thumbprint, so that I can match it to the workload.

### Issuance and renewal

45. As an operator, I want an order for names covered by the account's Grant issued automatically, without human approval, when the account is active, the Grant is active, the CSR satisfies the Profile, and HTTP-01 passes (if required), so that renewals are fully automatic.
46. As an operator, I want an order for a name not covered by the Grant rejected with a clear ACME error, so that misconfiguration is obvious.
47. As an operator, I want each renewal to use a fresh key when my client generates one, so that key rotation happens without downtime.
48. As a Team member, I want to be notified when issuance for one of my active Machines is rejected (at most once per Machine per 24h), so that I can fix it before the Certificate expires.
48a. As a Team member, I want a warning when a Machine has not renewed by 2/3 of its Certificate's lifetime, and when a Certificate expires in 7 days and 1 day, so that outages are prevented.
48b. As a Team member, I want a renewal to mean a new Certificate for the same name set on the same Machine, so that the renewal chain is meaningful.
49. As a Team member, I want to list all Certificates issued under my Grants with serial, names, validity and the account that requested them, so that I have an inventory.
49a. As a Team member, I want a Certificate's details (Subject, SANs, Issuer, serial, key, signature algorithm, key usages, SHA-256 fingerprint, CRL and CA Issuers URLs, Grant and pinned Profile Version), so that I can verify what was issued.
49b. As a Team member, I want to see when and how a Certificate was issued (exact time, ACME order, first issuance or renewal of which Certificate, source address and ACME client of the request), so that I can trace issuance to a machine.
49c. As a Team member, I want to download a Certificate as PEM, as full chain (Certificate plus Issuing CA), the CA chain (Issuing CA plus Root CA) and as PKCS#7, so that I can configure servers and trust stores.
49d. As a Team member, I want a view per Machine with label, ACME client, last address and contact, enrollment details (who created the EAB Token and when, account key and thumbprint), Certificate history and activity, so that I know each enrolled workload.

### Notifications

48c. As any user, I want a "My notifications" page where I subscribe to Notification Categories for the Teams I can read, each delivered immediately, as a daily or weekly Digest, or not at all, to the e-mail address from my sign-in, so that I get exactly what I need (Personal Subscription). It is additional to a Grant's Notification Addresses.
48d. As an Approver, I want my Personal Subscription to default to a daily Digest at 08:00 with Security immediate, so that IT-Security has an overview without noise.
48e. As a user, I want Digests sent in the configured time zone, which I can override, so that they arrive at a sensible hour.
48f. As an Admin, I want Personal Subscriptions paused 7 days after the last sign-in, so that leavers and people removed from a Team or IT-Security stop receiving mail soon.
48g. As an IT-Security team, I want a shared IT-Security mailbox (configured) that receives waiting requests, escalations and 7-day Grant expiry warnings, so that nothing depends on one person.
48h. As a Team member, I want Notification Addresses notified when a Machine enrolls and when an EAB Token is created, so that unexpected enrollments are noticed.
48i. As a Team member, I want time-based warnings bundled per Grant per day, while decisions, Security events and failures are sent immediately, so that I'm not flooded.
48j. As a user, I want e-mails in English with text and HTML parts, a `[still-certs]` subject prefix and deep links into the UI, and never containing secrets, so that they're useful and safe.
48k. As an Admin, I want global webhooks in the config file and a Notifications page listing deliveries, where those that failed for 24h can be resent, so that I can operate delivery.
48l. As a Team Admin, I want one webhook for my Team with a generated HMAC-SHA256 secret (shown once, rotatable with 24h overlap) and the Notification Categories it receives, so that my chat tools get signed JSON events.
48m. As an Admin, I want SMTP configured in the config file with a test-send button, so that I can verify mail delivery.
48n. As an Admin, I want a Settings page where I can change SMTP, the IT-Security mailbox, the default time zone, global webhooks, the ticket system and the Triage thresholds without a restart, so that I don't need to redeploy for operational changes (ADR 0006).
48o. As an Admin running still-certs with GitOps, I want every setting that has a value in the config file to be read-only in the console, and `console.settingsReadOnly` to lock all of them, so that the running configuration never drifts from Git.
48p. As an Admin or Auditor, I want to see each setting's source (config file, console or default), so that I know where to change it.
48q. As an Admin, I want secrets (SMTP password, webhook secrets) write-only in the console and stored encrypted, so that nobody can read them back.
48r. As an Auditor, I want every console settings change audited with old and new values (secrets only as "changed"), so that configuration changes are traceable.
48s. As an Admin, I want to export the effective settings as YAML without secrets, so that I can move a console-managed installation to GitOps.

### Revocation

50. As a Team member, I want to revoke my Team's Certificates, so that I can respond to a key compromise.
50a. As a Team Admin, I want to revoke my Team's Grants, so that the Team can retire a service without waiting for IT-Security.
51. As an Approver, I want to revoke any Certificate, so that IT-Security can respond to incidents.
52. As an Approver, I want revoking a Grant to always deactivate its ACME Accounts, so that no further Certificates are issued under it.
53. As an Approver, I want to choose, when revoking a Grant, whether its existing Certificates are revoked too, so that I can trade off security against disruption.
54. As a relying party, I want revoked Certificates to appear in the next CRL, so that revocation takes effect.

### Audit

55. As an Auditor, I want every decision and state change (sign-in, Zone assignment, Profile change, Grant request/approval/rejection/revision/revocation, EAB Token creation and revocation, account registration/deactivation, issuance, revocation, config-relevant admin action) recorded with actor, time and details, so that I can reconstruct what happened.
56. As an Auditor, I want the audit log to be append-only and hash-chained, with a verification operation, so that tampering is detectable.
57. As an Admin, I want to configure Audit Sinks (syslog, Elasticsearch), so that audit events reach the corporate SIEM.
58. As an Auditor, I want to search and filter audit records in the UI and API, so that I can answer questions quickly.

### Interfaces

59. As a user, I want a clean web UI embedded in the binary, so that I need nothing else installed.
59a. As a user, I want multi-field forms (Request Grant, Assign Zone, Profile editor) as full pages with a live summary of checks and consequences next to the form, and details in side panels I can expand, so that complex decisions are easy to review.
59b. As an Approver assigning a Zone, I want to see the resulting ownership tree and which active Grants of other Teams would be affected, so that I don't break renewals by accident.
60. As an automation engineer, I want a REST API covering everything the UI can do, so that I can integrate still-certs into pipelines.
60a. As a user, I want every list (Grants, Certificates, Machines, audit records, deliveries) paginated newest first, and Certificates and Machines listable across all Grants I can read, so that large inventories stay fast.
61. As an operator, I want a CLI built into the same binary, so that I can script tasks from a terminal.
62. As a user of an AI assistant, I want an MCP server that acts as me (using my OIDC token) and can read status, Grants, Certificates and audit records and draft Grant requests, so that I can work with still-certs from my assistant.
63. As an Approver, I want the MCP server unable to approve Grants or revoke anything, so that an AI agent can never make a security decision.
64. As an Admin, I want webhook and email notifications configurable (see Notifications), so that teams can route them to their chat tools.

### Operations

65. As an operator, I want to run still-certs as a single binary with embedded SQLite for evaluation, so that trying it out takes minutes.
66. As an operator, I want PostgreSQL supported (and required in production), so that still-certs can run highly available.
67. As an operator, I want an OCI image and Helm chart, so that I can deploy on Kubernetes.
68. As an operator, I want an RPM with a systemd unit for RHEL 9/10, so that I can deploy on VMs.

## Implementation Decisions

- **Own CA** (ADR 0001): still-certs implements signing, CRL generation and CA hierarchy itself on Go's standard crypto libraries. The Issuing CA key is accessed only through a signer interface, so an HSM/PKCS#11 signer can be added later. No OCSP; CRLs only.
- **Single binary** (ADR 0002), written in Go, bundling the ACME server, REST API, embedded web UI, CLI, MCP server, audit pipeline and notifiers.
- **Storage**: SQLite, PostgreSQL and CockroachDB, through one shared SQL dialect rather than a repository interface per database ([ADR 0007](../adr/0007-shared-sql-serializable-postgres-family.md)). Transactions on the PostgreSQL family are serializable and retried on conflicts. PostgreSQL or CockroachDB is required in production. SQLite is single-node only.
- **Grant is the proof of control** (ADR 0003): no ACME challenges by default. New ACME orders get pre-valid authorizations when the account's Grant covers the names. If the Grant requires HTTP-01, a real HTTP-01 challenge is issued instead.
- **ACME** implements RFC 8555 including External Account Binding and key change. Each EAB Token belongs to exactly one Grant, is single-use, and has a TTL (default 24h). Its HMAC key is stored encrypted, since it has to be available for verification.
- **Main modules** (deep modules with small interfaces):
  - *CA*: issue from an approved request, revoke, produce CRL; hides keys, serials and the signer.
  - *Policy*: evaluates a CSR plus requested names against a Profile Version, Grant and Zones; returns accept or a list of violations.
  - *Governance*: Teams, Zones, Profiles and Profile Versions, Grants and Grant Revisions, approvals, revocation; enforces role and Zone rules.
  - *ACME*: the protocol layer; delegates all decisions to Governance, Policy and CA.
  - *Audit*: append-only, hash-chained event store with verification and pluggable Audit Sinks (syslog, Elasticsearch).
  - *Identity*: OIDC sign-in and token verification, group → role mapping from config and group → Team mapping from registered Teams (exact claim value).
  - *Notify*: email and webhook delivery of domain events, Digests and time-based warnings.
  - *Interfaces*: REST API (canonical), with UI, CLI and MCP as clients of the same application services.
- **Issuance decision** for an order requires all of the following:
  - the ACME Account is active
  - the Grant is approved and unexpired
  - every name is covered by the Grant and lies in the Team's Zones
  - the CSR satisfies the effective Profile Version: the Grant's pinned version, or the newer one after its grace period ends
  - HTTP-01 passes, if required
- **Grant lifecycle**: requested → approved | rejected; approved → expired | revoked. Every change creates a Grant Revision that needs approval (no self-approval); the current Grant stays valid meanwhile and keeps its ID. At most one Revision is pending. Names a pending Revision removes are excluded from issuance at once, removed for good on approval (revoking their Certificates if the requester chose so) and restored on rejection. Approving a Revision restarts the Grant's lifetime; a Re-approval is a Revision without changes. Grants record `decidedAt` and `revokedAt`; Certificates record the revision number.
- **Teams** (ADR 0004): registered by Approvers or Admins with a display name, a member group and an optional Team Admin group, matched against the exact `groups` claim value. Team Admin implies membership. Teams are archived, never deleted. Entra ID must emit only groups assigned to the application; a group overage claim refuses sign-in. The dev IdP emits both GUID-style and path-style groups.
- **Grant Transfer** (ADR 0005): an Approver action with a mandatory comment, allowed when all names lie in the receiving Team's Zones. It keeps ID, Machines, Certificates and lifetime, withdraws a pending Revision and invalidates unused EAB Tokens.
- **Notifications**: the hash-chained audit log is the transactional outbox: a worker tails it by sequence number from a stored cursor, renders deliveries per recipient and delivers them with retry and backoff, gives up after 24h and audits delivery metadata only. An hourly scan raises time-based warnings once per threshold (only the nearest one if several are crossed at once) and writes them as one `grant.warnings_raised` audit event per Grant, at most one per 24h unless a held-back warning would otherwise arrive after its deadline; held-back warnings that no longer apply (renewed, revoked) are dropped. Certificate expiry warnings only apply to thresholds within the last third of the lifetime. Recipients are a Grant's Notification Addresses (filtered by category), Personal Subscriptions, the IT-Security mailbox, the Team webhook and global webhooks. Each sign-in records the user's e-mail (`email` claim) and roles, so Personal Subscriptions reach users between sign-ins; because those roles may be stale, they are trusted for 7 days and Personal Subscriptions pause until the next sign-in. A Personal Subscription has a rhythm per category (immediate, daily, weekly, off), an optional Team filter (default: every Team the user can read) and an optional time zone; Approvers without one get the default. Waiting requests go to Approvers' subscriptions (category Decisions) and immediately to the IT-Security mailbox, never to Notification Addresses or Team webhooks; Digests list them with their age instead of queuing them. Digests are assembled by the hourly scan at 08:00 local time (weekly: Mondays) and skipped when empty; working days are Monday to Friday without holidays. Webhooks receive JSON events signed with HMAC-SHA256.
- **Settings** (ADR 0006): operational settings (SMTP, IT-Security mailbox, default time zone, global webhooks, ticket system, Triage thresholds) come from the config file, else the console (stored in the database), else the default. A setting present in the file, even with an empty value, is locked in the console; `console.settingsReadOnly` locks all. Bootstrap and security settings (listen address, external URL, database, key encryption key, OIDC and role groups, CA setup, poll interval) are file-only. Admins change settings with `PATCH /api/v1/settings`, one whole setting at a time, effective immediately; `null` resets a setting to its default. A change is audited as `settings.changed`, including resets and values set equal to the default. The test mail moves from the Notifications page to the Settings page. Secrets are write-only and sealed with the key encryption key. `GET /api/v1/settings/export` returns the effective settings as YAML without secrets.
- **Pagination**: all list endpoints return `{items, next}` with an opaque cursor; `limit` defaults to 100, maximum 500; newest first. Filtering happens in the database. Reference data (Profiles, Zones, Teams) is small and comes back as one complete page without a cursor.
- **Zones**: each Zone belongs to exactly one Team, and a name resolves to its most specific Zone.
- **Certificate Subject**: each Grant stores a Common Name (one of its non-wildcard names) and an Organization (one of the allowed Organizations of its Profile Version). Every Grant name is a SAN; an ACME order may request any subset. The Issuer is always the Issuing CA's own DN and cannot be chosen per Grant. The CSR's CN is ignored: the Grant's CN is used if it is among the ordered names, otherwise the first ordered name.
- **Grant metadata**: a justification, Notification Addresses with their Notification Categories (at least one address; Security always subscribed; Team Default Notification Addresses prefill the request) and optional ticket keys. The ticket system is server configuration: display name, URL template (e.g. `https://jira.example.corp/browse/{key}`), key pattern, and whether a ticket is required.
- **Issuance metadata**: every Certificate records the ACME order, order creation and issue time, the predecessor Certificate of the same ACME Account for the same name set (renewal), the source address and the ACME client's User-Agent. ACME Accounts record who created their EAB Token and when, the public account key and its thumbprint, a free-text label, last contact time and address.
- **Downloads**: REST endpoints return a Certificate as PEM, full chain, CA chain and PKCS#7. Private keys are never held by still-certs.
- **Web UI** (validated by the prototype on branch `prototype/ui-variants`): light enterprise admin console, left navigation (Grants, Approvals, Certificates, Zones, Certificate Profiles, Audit log), no emojis. Embedded in the binary and served at `/`; it signs in with OIDC authorization code + PKCE and calls the REST API with the user's token. The UI calls ACME Accounts "Machines".
- **Revoking a Grant** always deactivates its ACME Accounts. Revoking its Certificates is optional and chosen by the Approver.
- **Roles**: Team member (request Grants and Revisions, create EAB Tokens, manage and deactivate own Machines, revoke own Certificates), Team Admin (member, plus Default Notification Addresses, the Team webhook and revoking the Team's Grants), Approver (IT-Security: Teams, Zones, Profiles, approvals, Re-approvals, Grant Transfers, any revocation), Auditor (read-only), Admin (Teams, Audit Sinks, notifications, CA operations).
- **MCP** runs with the caller's OIDC identity and exposes read and draft-request tools only. Approval and revocation tools are not exposed.
- **Defaults**:

  | Setting | Default |
  |---|---|
  | Certificate lifetime | 30 days |
  | Grant lifetime | 12 months |
  | Grant expiry warnings | 30 and 7 days before expiry |
  | Certificate expiry warnings | 7 and 1 days before expiry |
  | Renewal overdue warning | at 2/3 of Certificate lifetime |
  | Failed issuance notice | at most 1 per Machine per 24h |
  | Approver Digest | daily at 08:00, Security immediate |
  | Request escalation | after 3 working days |
  | Notification delivery give-up | 24h |
  | Webhook secret rotation overlap | 24h |
  | Orphaned Team | 90 days without sign-in |
  | Paused Personal Subscription | 7 days after the last sign-in |
  | Page size | 100 (max 500) |
  | Profile grace period | 60 days |
  | EAB Token TTL | 24h |
  | Triage queues | waiting > 3 days, ending within 30 days, never enrolled after 14 days, idle after 90 days (configurable) |

## Testing Decisions

- **One seam: the HTTP boundary of the binary.** Tests start the full application in-process and drive it only through its ACME endpoint (using a real Go ACME client, as certbot or cert-manager would), its REST API and its MCP endpoint.
- **Test doubles are injected at the edges, not tested as seams**:
  - a fake OIDC issuer minting tokens for chosen users and groups
  - a controllable clock, for expiry, grace periods and renewals
  - recording fakes for Audit Sinks, email and webhooks
  - a fake workload HTTP server for HTTP-01
- **A good test** asserts externally observable behavior only:
  - HTTP and ACME responses
  - parsed issued Certificates and CRLs, including key, lifetime, SANs and serial in the CRL
  - audit events, including hash-chain verification
  - notifications sent

  Tests never reach into internal tables or private functions.
- **The whole suite runs against SQLite, PostgreSQL and CockroachDB.**
- Key scenarios to cover:
  - end-to-end enrollment and renewal
  - name outside Grant
  - name outside Zone
  - nested Zones
  - expired or revoked Grant
  - single-use EAB Token, and expired EAB Token
  - Profile violation
  - Profile tightening with a grace period
  - Grant Revision keeping the old Grant valid; name removal blocking at once and restored on rejection
  - Grant Transfer between Teams
  - Team mapping with Entra-style and Keycloak-style group claims, and overage refusal
  - notifications by category, Digest and escalation
  - Grant revocation with and without Certificate revocation
  - four-eyes/role enforcement
  - MCP refusing approval
  - audit tamper detection
- **Prior art**: none. This is a new repository.

## Out of Scope

- Secrets management, which comes later and reuses identity, roles, approvals and audit.
- HSM/PKCS#11 signer.
- Kubernetes ServiceAccount-token based issuer for cert-manager.
- Claim-by-thumbprint account binding.
- Multi-stage approval chains.
- Public ACME CAs such as Let's Encrypt.
- OCSP.
- Using an existing host identity system (IdM/FreeIPA, AD, Satellite) as a second factor.

## Further Notes

- Domain vocabulary is defined in `GLOSSARY.md`. Decisions are recorded in `docs/adr/0001`–`0005`.
- Implementation order for the remaining work: review leftovers (Teams registry, list-all and pagination, Machine label/JWK/deactivation, `decidedAt`/`revokedAt`, Grant activity, `reason` → `justification`) → notifications → Grant Revisions and Grant Transfer → Profile Versions → Audit Sinks → CLI → MCP.
- The ACME Renewal Information extension (RFC 9773) could later let still-certs trigger early renewals; check client support before relying on it.
- One Grant per ACME Account means one cert-manager Issuer or Traefik resolver per Grant. This is accepted.
- The UI should make the approval view especially clear: wildcard names, HTTP-01 setting, Profile Version, Zones, ticket links.
- The UI prototype (`internal/ui/prototype/console.prototype.html` on branch `prototype/ui-variants`) is the visual reference for the real UI.
- Grants at scale: the prototype on branch `prototype/itsec-grants-at-scale` compared a Triage inbox, a query-and-facets table and a Team posture view for thousands of Grants. Verdict: the Triage inbox (stories 28a–28c).
- Open: whether assigning a nested Zone that breaks another Team's active Grants is blocked or only warned (prototype warns). Zones can only be assigned to registered Teams.
