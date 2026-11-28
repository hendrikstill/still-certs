# Teams are registered in still-certs; membership comes from directory groups

A Team exists only once an Approver or Admin registers it in still-certs and maps it to the exact group value the identity provider puts in the token (an Entra ID group object ID or a Keycloak group path), with an optional second group for Team Admins. Who belongs to a Team is still read live from the user's token, never stored. We rejected deriving Teams automatically from group-name prefixes, because Entra ID emits opaque GUIDs rather than names. Zones, Grants and notification defaults also need a stable owner that survives group renames and outlives its members. Membership stays in the existing AD groups, so leaving a group still removes access at once.

## Consequences

- Personal Subscriptions are the one exception: mails go out while the user is offline, so each sign-in records the user's Teams and roles. They are trusted for 7 days only, after which the subscription pauses until the next sign-in. A member removed from a group can therefore keep receiving mail for up to a week.
- Teams are archived, never deleted, so history and audit stay resolvable.
- A wrong group value shows up as a Team with no "members seen".
- Entra ID must be configured to emit only groups assigned to the application. Sign-in is refused on a group overage claim rather than calling Microsoft Graph.
