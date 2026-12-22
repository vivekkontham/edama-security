# Edama community edition · implementation notes

This change set covers account controls, self-hosting defaults and presentation.

## Release review

- Apache-2.0 covers original project code you have authority to release. Check authorship and retain required third-party notices. No subscription check or license server was added. The license does not grant rights to unrelated third-party software.
- **Do not publish the original repository history without a secrets review.** Earlier inspection showed a tracked .env on main. Treat any actual credentials as exposed, rotate them with their issuers and coordinate history cleanup. The patch contains no live .env or database.
- AI is off in the example environment. Saved external providers and real API keys no longer enable reporting. Only the local Ollama marker and an allowed local address can enable the optional client. The OpenAI Python library remains as a protocol client. Inspect existing settings, redirects, proxies and model licenses separately. This is not a network egress control.
- Valkey replaces the Redis server image. Service names remain stable. Port 6379 is no longer published by Compose. Compatibility with existing broker data and Kubernetes storage is unverified. No live migration was performed.
- This is not a full dependency license audit. Review transitive packages, container images, models, Redistributable assets and external service terms separately. No claim of zero hosting cost or compliance certification.

## Account controls

Use a private interactive terminal with the existing database and encryption key, and run `python -m app.factors` for an existing user. The user enters their password, saves the displayed setup key privately, then confirms one code. Avoid shared screens and recorded terminals. The seed is sensitive. There is no self-service reset. Confirm a recovery process before enrolling anyone. Enrollment is optional per user. It invalidates older sessions and consumes the confirmation code. Clocks must agree. Keep the existing authentication rate limits and use HTTPS.

Account activity shows the user's last 30 recorded changes, including sign-ins. New SQLite triggers record account creations, selected updates, deletions and authenticator enrollments. They reject ordinary updates and deletes of history. A privileged database writer can remove triggers or replace the database. This is not immutable storage, full administrative attribution or coverage of historic changes.

## Offline data protection

Run the utilities only under a trusted account. Use a private destination outside the repository and public web roots, with restrictive ACLs and encryption at rest. Each snapshot contains the entire SQLite database, including account metadata, password hashes and encrypted records. Protect the encryption key separately. Logs, files outside the database, authentication secrets and external state require separate backup.

- `python account_maintenance.py SOURCE_DB PRIVATE_DIRECTORY --hours 24` takes an immediate snapshot and repeats while the process runs. Omit the interval for a single snapshot. Run a single instance per directory. Monitor capacity and choose a retention policy. Nothing automatically deletes old snapshots.
- `python database_copy.py restore SNAPSHOT_DB NEW_DB_PATH` copies a snapshot into a new file and runs SQLite integrity checks. Existing files are refused. Test recovery offline with the matching keys. Do not overwrite a running database. Review stale sessions and MFA state after any recovery.
- Mail is off by default. For optional aggregate email, set EDAMA_ADMIN_EMAIL, EDAMA_MAIL_FROM and EDAMA_SMTP_HOST. Implicit TLS uses port 465 unless EDAMA_SMTP_PORT is set. Authentication uses EDAMA_SMTP_USER and EDAMA_SMTP_PASSWORD if a user is specified. Supply credentials privately. The first report counts all recorded events. The cursor belongs to one database history. Start a fresh directory after restoring an earlier snapshot. Delivery is best effort and may repeat after interruptions.

## Interface

Preferences are saved in this browser and shared by accounts on this browser. Light, dark and system themes are available. Overview, priority list and charts can be hidden independently. Sign-in and preference strings support English and Spanish. Other screens remain mostly English. Some legacy chart and table styles still use fixed colors. The controls do not enforce data access restrictions.

## Checks and boundaries

Four isolated tests in tests/test_account_controls.py cover authenticator enrollment and replay, session invalidation, input format, SQLite recovery, ordinary audit mutation and mock mail delivery. Run with `python -m unittest discover -s tests -p test_account_controls.py`. The desktop and mobile screenshots use the actual HTML, CSS and preferences script with the sign-in view visible, without a live authentication backend. Full login, live mail, authenticated screens, database upgrade, container and integration tests are outstanding.

| Requested area | Remaining work |
| --- | --- |
| Account identity | SAML, Entra ID, Google Workspace, LDAP/AD, SCIM, self-service MFA recovery and enrollment enforcement |
| Organization boundaries | Tenant data separation and cross-tenant authorization tests |
| Audit | Independent immutable storage, actor attribution and retention |
| Integrations | Jira, ServiceNow, Slack and Teams. SMTP digest is separate from a notification center |
| Infrastructure | PostgreSQL migration, HA, managed scheduling, retention and failover testing |
| UX | Full dashboard builder, complete localization, authenticated accessibility testing and independent certification |
| Publication | History cleanup, license audit, dependency inventory and release approval |
