# User guide

How to use the still-certs web console. It is written for Team members, Team Admins, IT-Security (Approvers), Auditors and Admins. The terms are defined in the [glossary](../GLOSSARY.md). For enrolling workloads, see the [ACME client guide](acme.md).

## Signing in and roles

Open still-certs in the browser and sign in with your corporate account. Your roles come from your directory groups:

| Role | Can |
|---|---|
| **Team member** | Request Grants for the Team's Zones, create EAB Tokens, label and deactivate the Team's Machines, revoke the Team's Certificates |
| **Team Admin** | Everything a member can, plus the Team's Default Notification Addresses, the Team webhook, and revoking the Team's Grants |
| **Approver** (IT-Security) | Register and archive Teams, assign Zones, define Certificate Profiles, approve or reject Grants, revoke anything, notify Teams |
| **Auditor** | Read everything, including the audit log and settings. Can change nothing. |
| **Admin** | Register Teams, change Settings, operate notification deliveries |

- Your Teams and roles are shown under your name in the top bar.
- If you are missing a Team, ask an Approver to check the Team's registered group.
- If you use Entra ID and sign-in fails with a "group overage" message, the app registration must emit only assigned groups. Contact your Admin.

## The core flow

1. **IT-Security** registers your Team and assigns it Zones, for example `shop.example.corp`.
2. **You** request a Grant for names in those Zones under a Certificate Profile.
3. **An Approver** approves it once.
4. **You** create an EAB Token and configure the workload's ACME client with it.
5. The workload gets and renews Certificates on its own until the Grant expires or is revoked.

## Teams

Navigation: **Governance → Teams**.

- Each Team has a display name, a **member group** and an optional **Team Admin group**. Group values are the exact values your identity provider puts in the token: an Entra ID object ID, or a Keycloak group path or name.
- **Members seen** lists who has signed in as a member. Use it to spot a wrong group value.
- A Team is flagged **orphaned** when none of its members has signed in for 90 days, while its Machines may still be renewing.
- **Team Admins** maintain:
  - **Default Notification Addresses**, which prefill new Grant requests. Changing them does not change existing Grants.
  - The **Team webhook**: one URL that receives the Team's events in the chosen categories. Its HMAC-SHA256 secret is generated and shown once. **Rotate** keeps the old secret valid for 24 hours.
- **Approvers** register Teams and **archive** them when they have no Zones and no active Grants left. Teams are never deleted.

## Zones

Navigation: **Governance → Zones**.

- A Zone is a DNS namespace that belongs to exactly one Team. A Team can only request names inside its own Zones.
- A name belongs to its **most specific** Zone. If `shop.example.corp` belongs to Team Shop, it wins over `example.corp`, which belongs to Team Infra.
- **Assign Zone** (Approvers) shows the resulting ownership tree, and which active Grants of other Teams would be affected, before you confirm. A Zone that already belongs to another Team cannot be assigned a second time.

## Certificate Profiles

Navigation: **Governance → Certificate Profiles**. Approvers define Profiles, and everyone can read them. A Profile sets:

- allowed **key algorithms** (ECDSA, RSA, Ed25519) with minimum sizes
- the **Certificate lifetime** (default 30 days) and the **Grant lifetime** (default 12 months)
- whether **wildcards** are allowed
- **allowed suffixes**, which constrain Grant names beyond the Zones
- allowed **Organizations** for the Certificate Subject

A CSR that breaks the Profile is rejected automatically, and the Team is told why.

## Grants

### Requesting a Grant

Go to **Grants → Request Grant** and fill in:

- **Team** and **names**. Each name is checked while you type: valid DNS name, in your Team's Zones, wildcard allowed, suffix allowed, no duplicates, not already covered by another active Grant.
- **Certificate Profile**.
- **Certificate Subject**: the Common Name (one of the non-wildcard names) and, if the Profile allows them, an Organization. Every name is also a SAN.
- **Justification**: why the Grant is needed. The Approver reads it.
- **Notification Addresses**, at least one, prefilled from the Team defaults. Each address subscribes to the Notification Categories:
  - **Decisions**
  - **Security** (always on)
  - **Warnings**
  - **Failures**

  Every category must reach at least one address.
- **Ticket keys** (for example `SHOP-123`), if a ticket system is configured. Your Admin may make them required.

The request is **pending** until an Approver decides.

### After approval

- The Grant is **approved** for its Grant lifetime, after which it **expires**.
- Warnings go out 30 and 7 days before expiry. To keep it, request a new Grant in time.
- On the Grant page you can:
  - create and revoke **EAB Tokens**,
  - see its **Machines**, **Certificates** and **activity**,
  - change the Notification Categories of its addresses. This applies immediately. Adding or removing addresses is not possible yet.
- **Team Admins** and **Approvers** can **revoke** a Grant. Revoking deactivates all its Machines. Revoking its Certificates too is optional.

### For IT-Security: the Triage inbox

Approvers see the Grants page as a **Triage inbox** of work queues with counts:

| Group | Queue | Contains |
|---|---|---|
| Decide | Pending | Requests waiting for a decision |
| | Waiting | Pending longer than 3 days |
| Review | Ending | Active Grants expiring within 30 days |
| | Active wildcards | Active Grants with wildcard names |
| Clean up | Never enrolled | Approved more than 14 days ago with no active Machine |
| | Idle | An active Machine, but no issuance for 90 days |
| Browse | All active / Everything | |

Admins can change the thresholds in Settings.

- Every queue can be filtered by name, Team or ticket key. Each row shows its signals: wildcard, ending, never enrolled, idle, waiting.
- **Approve or reject** a Grant with a comment. You cannot approve your own request.
- **Bulk actions** apply to up to 500 selected Grants with one shared, mandatory comment:
  - **Bulk approve** first lists every name, with wildcards highlighted.
  - **Bulk revoke** must be confirmed by typing the number of Grants, and can revoke the active Certificates too.
  - Each Grant gets its own audit event. Grants that can't take the action are reported with the reason.
- **Notify Teams** sends a notice about selected active Grants, for example "please enroll or clean up":
  - The subject and text are prefilled from a template for the current queue.
  - Each Notification Address in category Warnings gets one e-mail listing all its selected Grants.
  - Team and global webhooks get one event per Grant.
- Waiting requests go to Approvers' Digests and to the IT-Security mailbox. They escalate to the mailbox after 3 working days.

## Machines and enrollment

- A **Machine** is a workload enrolled through ACME. Each Machine is bound to exactly one Grant.
- To enroll one:
  1. Open the Grant and choose **Create EAB Token**.
  2. Copy the Key ID and HMAC key. They are shown once.
  3. Configure the client within 24 hours. See the [ACME client guide](acme.md).
- The token works once. Unused tokens can be revoked with a comment.
- The Grant's addresses are notified when a token is created and when a Machine enrolls, so unexpected enrollments get noticed.
- The Machine view shows:
  - your **label**
  - the ACME client and last address
  - last contact
  - who created the enrollment token and when
  - the account key and its thumbprint
  - the Certificate history and activity
- **Deactivate** a decommissioned or compromised Machine. It can then no longer obtain Certificates. You can optionally revoke its Certificates.

## Certificates

Navigation: **Certificates** lists every Certificate you can read, newest first.

- The details show:
  - Subject, SANs, Issuer, serial, key and signature algorithm
  - key usages and SHA-256 fingerprint
  - CRL and CA Issuers URLs, Grant and Profile
  - how the Certificate was issued: time, ACME order, first issuance or renewal of which Certificate, source address and client
- **Download** formats:
  - Certificate PEM
  - full chain (Certificate plus Issuing CA)
  - CA chain (Issuing CA plus Root CA)
  - PKCS#7 (`.p7b`)

  still-certs never holds private keys.
- **Revoke** a Certificate after a key compromise. Team members can revoke their Team's Certificates, and Approvers any Certificate. Revoked Certificates appear in the CRL.
- The Root CA, the Issuing CA and the CRL are linked at the bottom of the navigation.

### Warnings you may receive

- A Machine has not renewed by two thirds of its Certificate's lifetime.
- A Certificate expires in 7 days, and again in 1 day.
- Issuance for one of your Machines was rejected. You get this at most once per Machine per 24 hours, with the reason, for example a key that the Profile doesn't allow.

Time-based warnings are bundled per Grant per day. Decisions, Security events and failures are sent immediately.

## My notifications

Navigation: **My notifications** sets up your **Personal Subscription**. It is extra to any Grant's Notification Addresses, never a replacement.

- For each Notification Category, choose a rhythm:
  - **immediately**
  - **daily Digest** (08:00)
  - **weekly Digest** (Mondays)
  - **off**
- Optionally limit it to some of the Teams you can read, and set your own time zone.
- Mail goes to the e-mail address from your sign-in.
- Approvers start with a daily Digest and Security immediately.
- Subscriptions pause 7 days after your last sign-in and resume when you sign in again.

## Notifications page (Admins, Auditors)

- Lists every e-mail and webhook delivery with its status.
- Deliveries are retried for 24 hours. Admins can **resend** the ones that were given up.

## Settings (Admins, Auditors)

Navigation: **Governance → Settings** holds the operational settings: SMTP and test mail, IT-Security mailbox, default time zone, global webhooks, ticket system, and Triage thresholds.

- The list on the left shows each setting's current value and its source:
  - **In Git**: set in the config file and locked here. Change it in the file and redeploy.
  - **Console only**: set by an Admin here. It is not in Git, so export and commit it to pin it.
  - **Default**: nobody set it.
- Select a setting to edit it. **Save** applies it immediately. **Reset to default** removes the console value.
- Secrets (the SMTP password and webhook secrets) are write-only. Leave the field empty to keep the current one.
- **Export as YAML** gives the effective settings, without secrets, ready for the config file.
- Every change is audited. Auditors see the page read-only.

See the [operator guide](operator-guide.md#settings-and-gitops) for the precedence rules.

## Audit log

Navigation: **Governance → Audit log** (Approvers, Auditors, Admins).

- Every state change is recorded with actor, time and details, in an append-only, hash-chained log.
- Filter by action, actor or subject.
- Each Grant also has its own **activity** view.

## Searching

The search box in the top bar finds names, serials and Grants.
