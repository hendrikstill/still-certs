# still-certs

Governs the issuance and rotation of TLS certificates for corporate workloads, with fine-grained rights, approvals and audit.

## Authority

**Internal CA**:
The certificate authority operated by still-certs, made up of an offline **Root CA** and an online **Issuing CA**.
_Avoid_: Issuer, PKI

**Root CA**:
The offline trust anchor of the **Internal CA**; it signs only **Issuing CAs**. By default this is an existing corporate root; still-certs can also create a new one.

**Issuing CA**:
The online intermediate of the **Internal CA** that signs every **Certificate**.
_Avoid_: Sub-CA, signer

**Certificate**:
A signed TLS certificate issued by the **Issuing CA** under a **Grant** and conforming to a **Certificate Profile**.
_Avoid_: Cert, TLS

**Certificate Profile**:
A set of rules defined by IT-Security (algorithms, key sizes, lifetime, whether wildcards are allowed, name constraints) that every **Certificate** under it must satisfy; requests that violate it are rejected without human review.
_Avoid_: Policy, template

**Certificate Subject**:
The identity written into every **Certificate** of a **Grant**: a Common Name chosen from the Grant's names and an Organization allowed by the **Certificate Profile**. The Issuer is always the **Issuing CA**.
_Avoid_: Issuer name, DN

**Profile Version**:
An immutable revision of a **Certificate Profile**; a tightened version binds existing **Grants** only after a grace period.

## Governance

**Team**:
A group of people registered in still-certs, whose members come from a directory group, that owns one or more **Zones**, its **Grants** and the **Machines** bound to them. still-certs holds the Team itself (identity, name, settings); the directory decides who belongs to it.
_Avoid_: Tenant, group, project

**Team Admin**:
A **Team** member who maintains the Team's settings (its **Default Notification Addresses** and where its notifications are routed) and may revoke the Team's **Grants**.

**Notification Addresses**:
The e-mail addresses of a **Grant** that hear about its approval, expiry, failed issuance and revocations; at least one per Grant.
_Avoid_: Contacts, recipients

**Notification Category**:
A group of events a recipient subscribes to: Decisions, Security, Warnings or Failures. Security cannot be unsubscribed from a **Grant**'s **Notification Addresses**.

**Digest**:
A daily or weekly summary e-mail that bundles a recipient's events instead of sending each one immediately.

**Personal Subscription**:
A user's own choice of **Notification Categories**, rhythm and **Teams**, delivered to the address from their sign-in; an extra channel next to a Grant's **Notification Addresses**, never a replacement.

**Default Notification Addresses**:
A **Team**'s addresses that prefill the **Notification Addresses** of new **Grant** requests; changing them does not change existing Grants.

**Orphaned Team**:
A **Team** none of whose members has signed in for a long time (default 90 days), while its **Machines** may still be renewing.

**Zone**:
A DNS namespace (e.g. `shop.corp`) that IT-Security assigns to a **Team**; each Zone belongs to exactly one Team, a name belongs to its most specific Zone, and a Team may only request **Grants** for names in its own Zones.
_Avoid_: Domain, namespace

**Grant**:
A time-limited, approved permission allowing a **Team** to obtain **Certificates** for a defined set of DNS names; issuance and renewal within a Grant need no further human approval until it expires.
_Avoid_: Permission, entitlement, certificate request

**Grant Revision**:
A proposed change to any part of a **Grant** (names, **Certificate Profile**, **Certificate Subject**, **Notification Addresses**, **Ticket References**); it takes effect only after approval, while the current Grant stays valid. A Grant has at most one pending Revision, and approving one restarts the Grant's lifetime. Names a pending Revision removes stop being issued at once and are restored if it is rejected.
_Avoid_: Grant update, change request

**Re-approval**:
A **Grant Revision** without changes, requested to extend a Grant before it expires.
_Avoid_: Renewal (reserved for Certificates), extension

**Justification**:
The requester's explanation of what a **Grant** is for, shown to the **Approver**.
_Avoid_: Reason (reserved for revocation reasons), purpose

**Grant Transfer**:
IT-Security moving a **Grant** to another **Team**; its **Machines** and **Certificates** move with it and keep working.
_Avoid_: Reassignment, handover

**Ticket Reference**:
A key in the corporate ticket system (e.g. Jira `SHOP-123`) linked to a **Grant** and shown as a deep link.
_Avoid_: Reference, issue

**Approver**:
A member of IT-Security who approves or rejects **Grants**.
_Avoid_: Reviewer

**Audit Sink**:
A destination (e.g. syslog, Elasticsearch) to which the tamper-evident audit log is streamed.
_Avoid_: Log target, exporter

## Workloads

**ACME Account**:
A workload's registration with the still-certs ACME endpoint, identified by its account key and bound to exactly one **Grant**. Protocol-level term; users see it as a **Machine**.
_Avoid_: Client, agent

**Machine**:
The user-facing view of an **ACME Account**: its Grant binding, enrollment, last contact, a free-text label given by the Team, and its **Certificate** history.
_Avoid_: Host, server, node

**Renewal**:
A **Certificate** issued to the same **Machine** for the same set of names as an earlier one, which it replaces; a re-enrolled Machine starts a new chain.
_Avoid_: Reissue, rotation

**EAB Token**:
A single-use, short-lived credential that binds a new **ACME Account** to a **Grant** at registration.
_Avoid_: API key, enrollment secret
