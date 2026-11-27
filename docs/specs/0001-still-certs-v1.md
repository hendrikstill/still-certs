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
2. As an Admin, I want roles (Team member, Approver, Auditor, Admin) derived from OIDC group membership, so that access is managed in the existing identity system.
3. As an Admin, I want Teams created automatically from OIDC groups matching a configurable prefix, so that I don't maintain a second list of teams.
4. As a user, I want my Team memberships read live from my token, so that leaving a group immediately removes my access.
5. As an Admin, I want the OIDC issuer, group-to-role mapping and CA setup defined in a config file and environment variables, so that deployments are reproducible and GitOps-friendly.
6. As an Auditor, I want read-only access to all Teams, Grants, Certificates and audit records, so that I can review compliance without being able to change anything.

### Certificate authority setup

7. As an Admin, I want to import an Issuing CA signed by the existing corporate Root CA, so that issued Certificates are already trusted everywhere.
8. As an Admin, I want the option to have still-certs create a new Root CA and Issuing CA, so that I can run it where no corporate root exists.
9. As an Admin, I want a new Root CA's private key exported for offline storage and not kept online, so that a compromise of the service doesn't compromise the root.
10. As an Admin, I want the Issuing CA private key encrypted at rest, with the decryption key supplied at startup (env var, file, systemd-creds or a Kubernetes Secret), so that a stolen database or disk doesn't leak the key.
11. As a relying party, I want still-certs to publish a CRL at a URL embedded in every Certificate, so that I can reject revoked Certificates.

### Zones

12. As an Approver, I want to assign DNS Zones to Teams, so that each Team can only request names it legitimately owns.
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
23b. As a Team member, I want to give one or more notification e-mail addresses per Grant (at least one, prefilled with my Team's defaults), so that the right people hear about approvals, expiry, failed renewals and revocations.
23c. As a Team member, I want to link one or more ticket keys (e.g. Jira `SHOP-123`) to a Grant, shown as deep links in the UI, so that approvers and auditors can trace the request to its change ticket.
23d. As a Team member, I want every name checked live while I type the request (valid DNS name, in a Zone of my Team, wildcard allowed by the Profile, suffix constraint, duplicates, already covered by another active Grant), so that I fix problems before submitting.
24. As a Team member, I want a Grant request for names outside my Team's Zones rejected immediately, so that I don't wait for an approval that can't happen.
25. As a Team member, I want to request wildcard names only when the Profile allows wildcards, so that IT-Security's policy is respected.
26. As a Team member, I want to mark a Grant as "requires HTTP-01", so that issuance also checks that the workload actually serves the name, where still-certs can reach it.
27. As an Approver, I want to see pending Grant requests with their names, Profile, wildcard flag and HTTP-01 setting, so that I can decide quickly.
28. As an Approver, I want to approve or reject a Grant with a comment, so that the decision and its reason are recorded.
29. As a Team member, I want to be notified (email and webhook) when my Grant is approved or rejected, so that I can proceed.
30. As an Approver, I want to be notified when a Grant request is waiting, so that requests don't stall.
31. As a Team member, I want adding names or changing the Profile to create a Grant Revision that requires approval, while the current Grant stays valid, so that changes never cause downtime.
32. As a Team member, I want removing names from a Grant to take effect immediately without approval, so that reducing scope is never blocked.
33. As a Team member, I want a warning 30 days before my Grant expires, so that I can get it re-approved in time.
34. As an Approver, I want to re-approve an expiring Grant in one click, so that the yearly review is cheap.
35. As a Team member, I want issuance under an expired Grant refused, so that abandoned services stop getting Certificates.

### Workload enrollment (ACME)

36. As a Team member, I want to create a single-use EAB Token for a Grant with a short TTL (default 24h), so that I can enroll one workload securely.
37. As an operator, I want to configure certbot on a RHEL VM with the still-certs ACME directory URL and an EAB Token, so that nginx gets Certificates with standard tooling.
38. As an operator, I want to configure a cert-manager ACME Issuer with the EAB Token stored in a Kubernetes Secret, so that Kubernetes workloads get Certificates with standard tooling.
39. As an operator, I want to configure a Traefik certificate resolver with EAB, so that Traefik gets Certificates directly.
40. As a Team member, I want an EAB Token to become unusable after one registration or once its TTL expires, so that a leaked token is of limited value.
41. As a Team member, I want each ACME Account bound to exactly one Grant, so that a compromised workload can only obtain names from that Grant.
42. As a Team member, I want to list my Team's ACME Accounts and see which Grant each belongs to and when it last ordered, so that I know what's enrolled.
43. As a Team member, I want to deactivate an ACME Account, so that a decommissioned or compromised workload can't obtain Certificates.
44. As an operator, I want ACME account key rollover supported, so that I can rotate the account key without re-enrolling.

### Issuance and renewal

45. As an operator, I want an order for names covered by the account's Grant issued automatically, without human approval, when the account is active, the Grant is active, the CSR satisfies the Profile, and HTTP-01 passes (if required), so that renewals are fully automatic.
46. As an operator, I want an order for a name not covered by the Grant rejected with a clear ACME error, so that misconfiguration is obvious.
47. As an operator, I want each renewal to use a fresh key when my client generates one, so that key rotation happens without downtime.
48. As a Team member, I want to be notified when issuance for one of my accounts fails, so that I can fix it before the Certificate expires.
49. As a Team member, I want to list all Certificates issued under my Grants with serial, names, validity and the account that requested them, so that I have an inventory.
49a. As a Team member, I want a Certificate's details (Subject, SANs, Issuer, serial, key, signature algorithm, key usages, SHA-256 fingerprint, CRL and CA Issuers URLs, Grant and pinned Profile Version), so that I can verify what was issued.
49b. As a Team member, I want to see when and how a Certificate was issued (exact time, ACME order, first issuance or renewal of which Certificate, source address and ACME client of the request), so that I can trace issuance to a machine.
49c. As a Team member, I want to download a Certificate as PEM, as full chain (Certificate plus Issuing CA), the CA chain (Issuing CA plus Root CA) and as PKCS#7, so that I can configure servers and trust stores.
49d. As a Team member, I want a view per ACME Account (shown as "Machine") with platform, ACME client, last address and contact, enrollment details (who created the EAB Token and when, account key and thumbprint), Certificate history and activity, so that I know each enrolled workload.

### Revocation

50. As a Team member, I want to revoke my Team's Certificates, so that I can respond to a key compromise.
51. As an Approver, I want to revoke any Certificate, so that IT-Security can respond to incidents.
52. As an Approver, I want revoking a Grant to always deactivate its ACME Accounts, so that no further Certificates are issued under it.
53. As an Approver, I want to choose, when revoking a Grant, whether its existing Certificates are revoked too, so that I can trade off security against disruption.
54. As a relying party, I want revoked Certificates to appear in the next CRL, so that revocation takes effect.

### Audit

55. As an Auditor, I want every decision and state change (sign-in, Zone assignment, Profile change, Grant request/approval/rejection/revision/revocation, EAB Token creation, account registration/deactivation, issuance, revocation, config-relevant admin action) recorded with actor, time and details, so that I can reconstruct what happened.
56. As an Auditor, I want the audit log to be append-only and hash-chained, with a verification operation, so that tampering is detectable.
57. As an Admin, I want to configure Audit Sinks (syslog, Elasticsearch), so that audit events reach the corporate SIEM.
58. As an Auditor, I want to search and filter audit records in the UI and API, so that I can answer questions quickly.

### Interfaces

59. As a user, I want a clean web UI embedded in the binary, so that I need nothing else installed.
59a. As a user, I want multi-field forms (Request Grant, Assign Zone, Profile editor) as full pages with a live summary of checks and consequences next to the form, and details in side panels I can expand, so that complex decisions are easy to review.
59b. As an Approver assigning a Zone, I want to see the resulting ownership tree and which active Grants of other Teams would be affected, so that I don't break renewals by accident.
60. As an automation engineer, I want a REST API covering everything the UI can do, so that I can integrate still-certs into pipelines.
61. As an operator, I want a CLI built into the same binary, so that I can script tasks from a terminal.
62. As a user of an AI assistant, I want an MCP server that acts as me (using my OIDC token) and can read status, Grants, Certificates and audit records and draft Grant requests, so that I can work with still-certs from my assistant.
63. As an Approver, I want the MCP server unable to approve Grants or revoke anything, so that an AI agent can never make a security decision.
64. As an Admin, I want webhook and email notifications configurable, so that teams can route them to their chat tools.

### Operations

65. As an operator, I want to run still-certs as a single binary with embedded SQLite for evaluation, so that trying it out takes minutes.
66. As an operator, I want PostgreSQL supported (and required in production), so that still-certs can run highly available.
67. As an operator, I want an OCI image and Helm chart, so that I can deploy on Kubernetes.
68. As an operator, I want an RPM with a systemd unit for RHEL 9/10, so that I can deploy on VMs.

## Implementation Decisions

- **Own CA** (ADR 0001): still-certs implements signing, CRL generation and CA hierarchy itself on Go's standard crypto libraries. The Issuing CA key is accessed only through a signer interface, so an HSM/PKCS#11 signer can be added later. No OCSP; CRLs only.
- **Single binary** (ADR 0002), written in Go, bundling the ACME server, REST API, embedded web UI, CLI, MCP server, audit pipeline and notifiers.
- **Storage**: one repository interface with SQLite and PostgreSQL implementations. PostgreSQL is required in production. SQLite is single-node only.
- **Grant is the proof of control** (ADR 0003): no ACME challenges by default. New ACME orders get pre-valid authorizations when the account's Grant covers the names. If the Grant requires HTTP-01, a real HTTP-01 challenge is issued instead.
- **ACME** implements RFC 8555 including External Account Binding and key change. Each EAB Token belongs to exactly one Grant, is single-use, and has a TTL (default 24h). Its HMAC key is stored encrypted, since it has to be available for verification.
- **Main modules** (deep modules with small interfaces):
  - *CA*: issue from an approved request, revoke, produce CRL; hides keys, serials and the signer.
  - *Policy*: evaluates a CSR plus requested names against a Profile Version, Grant and Zones; returns accept or a list of violations.
  - *Governance*: Teams, Zones, Profiles and Profile Versions, Grants and Grant Revisions, approvals, revocation; enforces role and Zone rules.
  - *ACME*: the protocol layer; delegates all decisions to Governance, Policy and CA.
  - *Audit*: append-only, hash-chained event store with verification and pluggable Audit Sinks (syslog, Elasticsearch).
  - *Identity*: OIDC sign-in and token verification, group → role and group → Team mapping (prefix-based).
  - *Notify*: email and webhook delivery of domain events.
  - *Interfaces*: REST API (canonical), with UI, CLI and MCP as clients of the same application services.
- **Issuance decision** for an order requires all of the following:
  - the ACME Account is active
  - the Grant is approved and unexpired
  - every name is covered by the Grant and lies in the Team's Zones
  - the CSR satisfies the effective Profile Version: the Grant's pinned version, or the newer one after its grace period ends
  - HTTP-01 passes, if required
- **Grant lifecycle**: requested → approved | rejected; approved → expired | revoked. Adding names or changing the Profile creates a Grant Revision that needs approval, and the current Grant stays valid meanwhile. Removing names applies immediately.
- **Zones**: each Zone belongs to exactly one Team, and a name resolves to its most specific Zone.
- **Certificate Subject**: each Grant stores a Common Name (one of its non-wildcard names) and an Organization (one of the allowed Organizations of its Profile Version). Every Grant name is a SAN; an ACME order may request any subset. The Issuer is always the Issuing CA's own DN and cannot be chosen per Grant. If the CSR's CN is absent from the order, the Grant's CN is used if it is among the ordered names, otherwise the first ordered name.
- **Grant metadata**: notification e-mail addresses (at least one; Teams have configurable default addresses that prefill the request) and optional ticket keys. The ticket system is server configuration: display name, URL template (e.g. `https://jira.example.corp/browse/{key}`), key pattern, and whether a ticket is required.
- **Issuance metadata**: every Certificate records the ACME order, order creation and issue time, the predecessor Certificate of the same ACME Account (renewal), the source address and the ACME client's User-Agent. ACME Accounts record who created their EAB Token and when, the account key thumbprint, last contact time and address.
- **Downloads**: REST endpoints return a Certificate as PEM, full chain, CA chain and PKCS#7. Private keys are never held by still-certs.
- **Web UI** (validated by the prototype on branch `prototype/ui-variants`): light enterprise admin console, left navigation (Grants, Approvals, Certificates, Zones, Certificate Profiles, Audit log), no emojis. Embedded in the binary and served at `/`; it signs in with OIDC authorization code + PKCE and calls the REST API with the user's token. The UI calls ACME Accounts "Machines".
- **Revoking a Grant** always deactivates its ACME Accounts. Revoking its Certificates is optional and chosen by the Approver.
- **Roles**: Team member (request Grants, create EAB Tokens, manage own accounts, revoke own Certificates), Approver (IT-Security: Zones, Profiles, approvals, any revocation), Auditor (read-only), Admin (Audit Sinks, notifications, CA operations).
- **MCP** runs with the caller's OIDC identity and exposes read and draft-request tools only. Approval and revocation tools are not exposed.
- **Defaults**:

  | Setting | Default |
  |---|---|
  | Certificate lifetime | 30 days |
  | Grant lifetime | 12 months |
  | Grant expiry warning | 30 days before expiry |
  | Profile grace period | 60 days |
  | EAB Token TTL | 24h |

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
- **The whole suite runs against both SQLite and PostgreSQL.**
- Key scenarios to cover:
  - end-to-end enrollment and renewal
  - name outside Grant
  - name outside Zone
  - nested Zones
  - expired or revoked Grant
  - single-use EAB Token, and expired EAB Token
  - Profile violation
  - Profile tightening with a grace period
  - Grant Revision keeping the old Grant valid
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

- Domain vocabulary is defined in `GLOSSARY.md`. Decisions are recorded in `docs/adr/0001`–`0003`.
- The ACME Renewal Information extension (RFC 9773) could later let still-certs trigger early renewals; check client support before relying on it.
- One Grant per ACME Account means one cert-manager Issuer or Traefik resolver per Grant. This is accepted.
- The UI should make the approval view especially clear: wildcard names, HTTP-01 setting, Profile Version, Zones, ticket links.
- The UI prototype (`internal/ui/prototype/console.prototype.html` on branch `prototype/ui-variants`) is the visual reference for the real UI.
- Open: whether assigning a nested Zone that breaks another Team's active Grants is blocked or only warned (prototype warns); whether typing an unknown Team on Zone assignment is allowed (prototype allows).
