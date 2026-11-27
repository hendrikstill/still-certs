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
A group of people, sourced from an OIDC group, that owns one or more **Zones**, its **Grants** and the **ACME Accounts** bound to them.
_Avoid_: Tenant, group, project

**Zone**:
A DNS namespace (e.g. `shop.corp`) that IT-Security assigns to a **Team**; each Zone belongs to exactly one Team, a name belongs to its most specific Zone, and a Team may only request **Grants** for names in its own Zones.
_Avoid_: Domain, namespace

**Grant**:
A time-limited, approved permission allowing a **Team** to obtain **Certificates** for a defined set of DNS names; issuance and renewal within a Grant need no further human approval until it expires.
_Avoid_: Permission, entitlement, certificate request

**Grant Revision**:
A proposed change to a **Grant** that adds names or changes its **Certificate Profile**; it takes effect only after approval, while the current Grant stays valid.
_Avoid_: Grant update, change request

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
A workload's registration with the still-certs ACME endpoint, identified by its account key and bound to exactly one **Grant**.
The UI labels it **Machine**.
_Avoid_: Client, agent

**EAB Token**:
A single-use, short-lived credential that binds a new **ACME Account** to a **Grant** at registration.
_Avoid_: API key, enrollment secret
