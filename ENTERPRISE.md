# Edama community administration

Apache-2.0 applies to the project's original code. All new Python dependencies are open-source packages. Use the local account, SQLite and in-app inbox without subscriptions. External identity, message, ticket and archival accounts are optional and may have their own fees. Neither this guide nor the test suite constitutes an independent compliance certification.

## Identity

Local accounts can open **Account center → Sign-in security**, re-enter the current password, enter the private setup key in a compatible authenticator and confirm a code within five minutes. Save the eight one-use recovery codes privately before leaving. Confirmation invalidates earlier sessions. A recovery code replaces the second factor for one login. It does not reset a lost authenticator. Enrollment is optional. The inbox shows the latest 50 account events. A read marker is stored by account.

For federation use an HTTPS origin and a confidential OpenID Connect client. The callback is the exact origin plus /auth/federation/KEY/callback. KEY is the configuration key below. The app uses Authlib's authorization code flow with state, nonce and PKCE. Use a single stable issuer per binding. The issuer and subject pair must match a provisioned record. Matching email alone grants no access.

Supply secrets through a protected environment outside version control. The following is a schema example with placeholders, not active settings.

    EDAMA_ORIGIN=https://app.example.org
    EDAMA_OIDC_SESSION_SECRET=<independent random secret, at least 32 characters>
    EDAMA_OIDC_PROVIDERS={"staff":{"issuer":"https://id.example.org/realms/staff","client_id":"edama","client_secret":"<secret>","label":"Staff sign-in"}}
    EDAMA_SCIM_PROVIDER=staff
    EDAMA_SCIM_TOKEN=<independent random bearer token, at least 32 characters>

Use a tenant-specific Entra issuer or the Google issuer in place of the example for direct OIDC. For a single free self-hosted broker, use Keycloak with SAML identity brokering or LDAP/Active Directory federation. These are upstream capabilities. No native SAML endpoint or direct LDAP bind is implemented here. Enforce directory MFA and organization policy upstream. Use an isolated signing secret, encryption key and hostname per installation. Do not use a shared wildcard cookie domain.

The SCIM subset at /scim/v2/Users supports list, get, create, limited PATCH and soft deactivation with DELETE. Send the configured bearer token only over TLS. Bootstrap a local admin first. Map externalId to the actual OIDC subject, userName to a unique username and emails[0].value to the email. The connector is scoped to the single issuer named by EDAMA_SCIM_PROVIDER. It does not import groups, assign admin rights, or take over existing users. Only active and displayName are patchable. A disabled user remains in the directory to prevent identity reuse. The initial viewer has no workspace access until an administrator assigns projects. There is no self-registration through SSO. Review local self-signup policy separately. Multiple direct providers require separate provisioning arrangements. The simplest option is one broker.

## Database and workspace boundaries

SQLite remains the default. Optional EDAMA_POSTGRES_DSN selects PostgreSQL. Use PostgreSQL 17 with citext, TLS and credentials for a dedicated database. The schema initializer requires DDL rights. The application selects a writable server through libpq. A multi-host DSN can select a new primary for new connections. Replication, elections, endpoint routing, in-flight transaction retries and scheduler leader election are not implemented. Do not assume multiple application instances are safe.

Use one isolated deployment per organization. EDAMA_WORKSPACE defaults to local and accepts 1 to 48 lowercase letters, digits or hyphens. Set it before first initialization. The database remembers its workspace name and tokens carry it. A mismatch fails closed. Never reuse databases, brokers, host directories, keys, or credentials between tenants. This does not partition a shared deployment or isolate a shared Docker daemon. The existing Compose stack mounts the host Docker socket. Do not treat it as a secure shared-tenant boundary.

The optional migrate_storage.py takes a path to an intact offline SQLite snapshot and imports into a new PostgreSQL database selected by EDAMA_POSTGRES_DSN. Use the same workspace ID and original encryption key. It verifies source integrity, checks for unknown tables and refuses nonempty targets. It imports data in a transaction without copying pending enrollments. It requires permission to disable and re-enable the two application audit triggers for the import. Schema initialization is separate. Keep the original and keys, compare counts and decrypt sample records before any cutover. No production migration has been performed. The SQLite snapshot utilities do not back up PostgreSQL. Plan separate PostgreSQL backups and restore tests.

## Account delivery

No automatic external sends are enabled. Account center → Services shows configuration presence for administrators, not connection health. The separate Python module app.community_delivery processes up to 500 account records per destination per invocation. Use one trusted scheduler per workspace and store delivery credentials only with the sender. The initial batch starts at the earliest event. Successful channels have independent cursors. A crash between delivery and checkpointing may cause duplicates. Check existing event volume before enabling ticket delivery.

| Optional destination | Settings |
| --- | --- |
| Self-hosted webhook | EDAMA_WEBHOOK_URL and optional EDAMA_WEBHOOK_TOKEN |
| Slack | EDAMA_SLACK_URL for a channel webhook |
| Teams | EDAMA_TEAMS_URL for an Adaptive Card compatible workflow |
| Jira | EDAMA_JIRA_URL for the issue creation endpoint, EDAMA_JIRA_EMAIL, EDAMA_JIRA_TOKEN, EDAMA_JIRA_PROJECT and optional EDAMA_JIRA_TYPE |
| ServiceNow | EDAMA_SERVICENOW_URL for the incident table endpoint and EDAMA_SERVICENOW_TOKEN |
| Object retention | EDAMA_ARCHIVE_URL, EDAMA_ARCHIVE_BUCKET, EDAMA_ARCHIVE_DAYS, EDAMA_WORKSPACE and boto3 credentials |

Chat, ticket and generic webhook payloads contain aggregate account counts. The archive includes event IDs, account IDs, timestamps and event types, including actor identifiers on selected admin actions. The archive requests compliance retention. This can prevent deletion until the retention period ends. Test only against a dedicated approved bucket with versioning and Object Lock. No real messages, tickets or retention policies were created. The ordinary database audit table cannot guarantee immutability against a database owner. Existing email digest settings remain separate.

## Interface and checks

Preferences lets users reorder and hide five dashboard sections, select a theme and switch between English and Spanish for selected surfaces. Browser preferences are shared across accounts on the same origin. Full translation, arbitrary widgets and independent accessibility certification remain outstanding.

Run isolated tests using unittest discovery for test_directory_controls.py and test_account_controls.py. Tests use temporary SQLite databases by default. EDAMA_TEST_PG is reserved for an empty disposable database per test. The tests use mock identity assertions, mock HTTP delivery and mock storage. They do not validate live credentials, signed provider responses, retention enforcement or real failover.

## Protocol references

[Keycloak administration](https://www.keycloak.org/docs/latest/server_admin/), [SCIM protocol](https://www.rfc-editor.org/rfc/rfc7644.html), [Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/), [Teams cards](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/connectors-using), [Jira issue creation](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/), [ServiceNow Table API](https://www.servicenow.com/docs/bundle/yokohama-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html), [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html).
