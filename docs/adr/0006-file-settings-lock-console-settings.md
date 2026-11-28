# A setting in the config file locks it in the web console

Admins can change operational settings (SMTP, the IT-Security mailbox, the default time zone, global webhooks, the ticket system and the Triage thresholds) in the web console, and they are stored in the database. A setting present in the config file (even empty, e.g. `webhooks: []` for "no global webhooks") is read-only in the console and the file's value always applies; `console.settingsReadOnly: true` locks every setting, so a deployment managed with GitOps can never drift from Git. We chose per-setting locking over a global "file or console" switch, so that small installations can start with a minimal file and configure the rest in the browser, while a complete file still gives full GitOps control. Bootstrap and security settings (listen address, external URL, database, key encryption key, OIDC and role groups, CA setup) are never editable in the console: an Admin could otherwise grant themselves the Approver role or lock everyone out.

## Consequences

- Each setting has one source: the file, the console, or the built-in default. The console shows it, and an export turns the effective settings into YAML (without secrets) for moving to GitOps.
- Console changes take effect without a restart and are audited with old and new values; secrets are write-only, stored encrypted with the key encryption key and audited only as "changed".
- Adding a value to the file overrides an earlier console value at the next start; the console value is kept but has no effect.
