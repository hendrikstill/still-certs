# IT-Security can move a Grant to another Team

An Approver can transfer a Grant to another Team directly, with a mandatory comment and no second approval, provided every name lies in the receiving Team's Zones. A Zone and its Grants can be moved together. The Grant keeps its ID, history, ACME Accounts and lifetime, so reorganisations never interrupt renewals. We chose this over forcing the new Team to request a fresh Grant and re-enroll every Machine, which would cause downtime for a purely organisational change. It still keeps ADR 0003's invariant that a Grant's names always lie in its Team's Zones.

## Consequences

- The old Team loses access immediately. The new Team sees the full history.
- A pending Revision is withdrawn and unused EAB Tokens are invalidated, so nothing prepared by the old Team takes effect later.
