# Restling Server

Restling Server is the centrally hosted, multi-user backend for Restling, an API client. It will manage user accounts, project access, collections, environments, and synchronization.

## Technology Stack

- Python 3.13+ and FastAPI
- PostgreSQL, SQLAlchemy 2.x (synchronous), and Alembic (database setup planned)
- uv, Ruff, Pyright, and pytest

## Getting Started

Install [uv](https://docs.astral.sh/uv/) and run:

```bash
uv python install 3.13
uv sync
make check
make run
```

The committed uv.lock file ensures reproducible dependency installation. Update and commit it whenever project dependencies change.
The development API runs at `http://127.0.0.1:8000`, with a basic process health check at `/health` and the generated OpenAPI documentation at `/docs`.

PostgreSQL-backed user management and database migrations
are implemented. Projects, collections, environments,
and synchronization remain future development milestones.

## Development Commands

Run `make help` for available commands. `make check` runs Ruff linting, formatting validation, Pyright, lockfile validation, and pytest.

### PostgreSQL Integration Tests

Restling Server uses real PostgreSQL databases for integration testing.

The test fixtures in `tests/integration/conftest.py` use the following isolation strategy:

1. Create a temporary PostgreSQL template database for each pytest session.
2. Apply all Alembic migrations to the template once.
3. Clone the migrated template into a separate database for each integration test.
4. Drop each test database after its test completes.
5. Drop the template database when the pytest session finishes.

This ensures database isolation while avoiding repeated migrations.

#### Requirements

- A running local PostgreSQL server.
- PostgreSQL credentials with permission to create databases (`CREATEDB`) and drop the databases owned by the test role.
- A local `.env` configuration containing:

```dotenv
POSTGRES_HOST=127.0.0.1
POSTGRES_DB=restling_dev
POSTGRES_USER=restling
POSTGRES_PASSWORD=your-local-password
```

Use a dedicated development/testing database role. Never use production credentials for integration tests.

The fixtures require `POSTGRES_DB=restling_dev` and a loopback PostgreSQL host (`localhost`, `127.0.0.1`, or `::1`).

#### Running Tests

```bash
uv run pytest
```

To run all quality checks:

```bash
make check
```

Tests automatically create temporary databases with generated names such as `restling_test_<uuid>`. These databases are deleted during normal fixture teardown.

**Safety:** The test fixtures execute PostgreSQL `CREATE DATABASE` and `DROP DATABASE` statements. They must only run against a trusted local testing server.

If pytest is forcibly terminated, temporary databases may remain and require manual inspection and cleanup.

CI environments must provide a compatible PostgreSQL instance, database privileges, and configuration before running integration tests.



### Production Authentication Rate Limiting

Production deployments must enforce rate limiting and request-abuse protection for authentication and credential-recovery endpoints at a trusted reverse proxy or API gateway.

This includes:

- `POST /api/v1/auth/login`
- `POST /api/v1/auth/activate`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/reset-password`
- `GET /api/v1/auth/session-recovery/sessions`
- `POST /api/v1/auth/session-recovery/complete`
- Other authentication and session-management endpoints
  as they are introduced.

Rate limiting must be applied before requests reach the FastAPI application. Configure appropriate request thresholds, burst limits, and responses for excessive requests based on the deployment environment.

Application-level password-recovery rate limiting supplements this protection. Recovery attempts are persisted in PostgreSQL and coordinated across concurrent requests and application workers.

Application-level rate limiting does not replace reverse-proxy or API-gateway protection.

### Trusted Client IP Addresses

Restling Server uses the client address resolved by the ASGI server for IP-based abuse prevention.

The application does not directly trust client-supplied `X-Forwarded-For`, `X-Real-IP`, or `Forwarded` headers.

Client IP addresses are validated and normalized before being used for rate limiting. Missing or invalid client addresses must not be replaced with arbitrary fallback addresses.

#### Direct deployment

When running without a reverse proxy, disable proxy-header processing explicitly:

```bash
uv run uvicorn restling_server.main:app \
    --no-proxy-headers
```

This ensures the application uses the actual connection address rather than client-supplied forwarding headers.

#### Reverse-proxy deployment

When running behind a trusted local reverse proxy, enable proxy-header processing and explicitly configure the trusted proxy address:

```bash
uv run uvicorn restling_server.main:app \
    --proxy-headers \
    --forwarded-allow-ips="127.0.0.1"
```

For containerized or remote reverse proxies, configure the actual trusted proxy addresses or narrowly scoped networks appropriate to the deployment.

Do not use wildcard proxy trust (`*`).

The reverse proxy or API gateway must sanitize incoming forwarding headers and construct a trustworthy forwarding chain.

Restrict direct access to the application server so that untrusted clients cannot bypass the reverse proxy or its request-abuse protections.

#### Security considerations

- Trust only explicitly configured reverse proxies.
- Do not blindly trust client-supplied forwarding headers.
- Do not expose application listeners through paths
  that bypass production gateway protections.
- Verify trusted-proxy configuration before accepting
  production traffic.
- Do not rely on application-local, in-memory rate-limit
  counters for multi-worker deployments.
- Avoid logging authentication credentials, activation
  tokens, or password-reset tokens.
- Rate limiting supplements token expiration, single-use
  enforcement, and credential validation; it does not
  replace them.


## Administrator CLI

Restling Server provides the `restling-admin` command for
privileged user-management operations.

### Initial administrator

Create the first administrator interactively:

```bash
uv run restling-admin bootstrap
```

The command prompts for an email address, display name,
and password. Bootstrap is only available before the
initial administrator has been created.

### Account invitations

An existing pending user can be invited using:

```bash
uv run restling-admin invite --user user@example.com
```

The command prompts for an administrator's email and password.

The administrator must be active, have the administrator
system role, and must not be required to reset their password.

With SMTP configured, Restling Server submits the invitation
by email. Without SMTP, the command displays a one-time
activation link for manual delivery.

To explicitly request manual delivery:

```bash
uv run restling-admin invite \
    --user user@example.com \
    --manual
```

The invitation expiry is controlled by
`RESTLING_INVITATION_EXPIRY_HOURS` (default: 24 hours).

Reissuing an invitation immediately invalidates earlier
activation links for that account.

### Invitation configuration

Set the trusted application URL in `.env`:

```dotenv
RESTLING_PUBLIC_URL=http://localhost:8000
RESTLING_INVITATION_EXPIRY_HOURS=24
```

Production application URLs must use HTTPS. Plain HTTP is
permitted only for supported loopback development addresses.

For local SMTP testing with Mailpit:

```dotenv
RESTLING_SMTP_HOST=localhost
RESTLING_SMTP_PORT=1025
RESTLING_SMTP_SECURITY=none
RESTLING_SMTP_FROM_EMAIL=restling@example.com
```

Mailpit's default web interface is available at
http://localhost:8025.

Unencrypted SMTP is permitted only for local loopback
connections. Production SMTP connections must use
STARTTLS or TLS.

### Authentication configuration

Restling Server supports configurable token lifetimes,
concurrent session limits, and credential retention:

| Environment variable | Default | Description |
| --- | --- | --- |
| `RESTLING_ACCESS_TOKEN_EXPIRY_MINUTES` | `15` | Access-token lifetime in minutes |
| `RESTLING_REFRESH_SESSION_EXPIRY_DAYS` | `7` | Absolute refresh-session lifetime in days |
| `RESTLING_MAX_ACTIVE_SESSIONS` | `2` | Maximum concurrent active sessions per user |
| `RESTLING_SESSION_RECOVERY_EXPIRY_MINUTES` | `5` | Restricted session-recovery credential lifetime in minutes |
| `RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS` | `30` | Historical session-recovery credential retention in days |

All settings must be positive integers.

Login, token issuance, refresh, authenticated session
management, and session-limit recovery are implemented.

#### Session-limit recovery

When a user provides valid login credentials but has reached
the configured active-session limit, the server returns
`409 SESSION_LIMIT_REACHED` with a short-lived, restricted
recovery credential.

The recovery credential authorizes only the following endpoints:

- `GET /api/v1/auth/session-recovery/sessions`
- `POST /api/v1/auth/session-recovery/complete`

The user can list their active sessions and select one to
replace. Recovery completion atomically revokes the selected
session, creates a replacement login session, and consumes
the recovery credential.

No additional password submission or login request is required.

Recovery credentials:

- Expire after five minutes by default.
- Are stored only as cryptographic hashes.
- Cannot authorize ordinary authenticated API operations.
- Cannot be reused after successful recovery completion.
- Are invalidated by applicable account and security
  lifecycle operations.

#### Recovery credential retention

Consumed, revoked, and expired recovery credentials are
retained for 30 days by default, configurable through
`RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS`.

Retention is calculated from:

- `consumed_at` for consumed credentials.
- `revoked_at` for revoked credentials.
- `expires_at` for expired, unused, and unrevoked credentials.

Usable credentials are not eligible for cleanup.

Recovery credential cleanup is implemented as a bounded,
transactional application operation with PostgreSQL row locking
to support concurrent execution safely.

Recovery credential cleanup is included in the scheduled
authentication maintenance command (`restling-admin cleanup-auth`).

Credential validity is enforced independently of cleanup
execution.

### Email address management

Restling Server supports verified self-service email changes and administrator-assisted email changes while preserving the user's immutable account identifier.

#### Self-service email changes

- `POST /api/v1/users/me/email-change` — request verification of a new email address.
- `POST /api/v1/auth/verify-email-change` — complete the email change using a one-time verification credential.
- `DELETE /api/v1/users/me/email-change` — cancel outstanding email-change verification credentials.

An authenticated user must provide their current password when requesting an email change.

The existing login email and sessions remain valid until verification succeeds. Self-service email changes require configured SMTP delivery and a trusted application URL.

#### Administrator-assisted email changes

- `PATCH /api/v1/users/{user_id}/email` — immediately change an active or suspended user's login email.
- `POST /api/v1/users/{user_id}/invitations/correct-email` — correct a pending user's email and replace the existing invitation.

Administrator-assisted changes for active or suspended accounts require the administrator's current password.

A successful change to an active or suspended account's login email revokes all existing login sessions and invalidates outstanding password-reset, email-change, and session-recovery credentials belonging to the affected user.

The affected user must authenticate again using the new email address. The account identifier and account status remain unchanged.

#### Email-change configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `RESTLING_EMAIL_CHANGE_EXPIRY_MINUTES` | `30` | Email-change verification credential lifetime in minutes |
| `RESTLING_EMAIL_CHANGE_COOLDOWN_SECONDS` | `60` | Minimum interval between successful verification credential issuances |
| `RESTLING_EMAIL_CHANGE_HOURLY_LIMIT` | `5` | Maximum successful verification credential issuances per hour |
| `RESTLING_EMAIL_CHANGE_SMTP_ATTEMPT_HOURLY_LIMIT` | `10` | Maximum SMTP delivery attempts per hour |

All settings must be positive integers.

Email-change operations enforce server-side authorization, email uniqueness, one-time credential validation, transactional consistency, and security auditing.

### Authentication maintenance and scheduled cleanup

The administrator CLI provides a dedicated maintenance command
for removing obsolete authentication records and historical
security audit records.

Run the command from the configured server environment:

```bash
uv run restling-admin cleanup-auth
```

The command does not require an authenticated application session.
Access must be restricted through the trusted server operating
environment and database credentials.

#### Cleanup operations and retention

| Record category | Default retention | Configuration |
| --- | --- | --- |
| One-time credentials | 30 days | `RESTLING_ONE_TIME_TOKEN_RETENTION_DAYS` |
| Session-recovery credentials | 30 days | `RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS` |
| Expired access credentials | 1 hour | `RESTLING_EXPIRED_ACCESS_TOKEN_RETENTION_HOURS` |
| Inactive login sessions | 30 days | `RESTLING_SESSION_HISTORY_RETENTION_DAYS` |
| Password-recovery attempts | At least 1 hour | Derived from `RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS` |
| Email-change SMTP delivery attempts | 1 hour | Fixed |
| Security audit records | 365 days | `RESTLING_AUDIT_LOG_RETENTION_DAYS` |

Configurable retention values must be positive integers.

Retention eligibility is determined independently for each record
category:

- Consumed one-time and session-recovery credentials are retained
  from their consumption timestamp.
- Revoked one-time and session-recovery credentials are retained
  from their revocation timestamp.
- Expired, unused, and unrevoked credentials are retained from
  their expiration timestamp.
- Expired access credentials are retained from their expiration
  timestamp.
- Inactive login sessions are retained from their revocation
  timestamp or, for unrevoked expired sessions, their expiration
  timestamp.
- Password-recovery attempts are retained from their creation
  timestamp for the greater of one hour or the configured
  password-recovery cooldown.
- Email-change SMTP delivery attempts are retained from their
  creation timestamp for one hour.
- Security audit records are retained from their creation
  timestamp.

Refresh-token replay history is retained with its associated login
session. Deleting an obsolete login session also removes its
dependent access credentials and refresh-token history.

Historical audit records remain independent of account existence.
Permanent account deletion does not bypass audit-log retention.

#### Execution and concurrency safeguards

The maintenance command:

- Captures a single UTC timestamp for the entire execution.
- Processes records in bounded batches of up to 1,000 records.
- Uses an independent database transaction for each batch.
- Uses PostgreSQL row locking with `SKIP LOCKED` to avoid waiting
  for records locked by competing transactions.
- Acquires a PostgreSQL session-level advisory lock to prevent
  overlapping maintenance executions against the same database.
- Releases the advisory lock when execution completes or fails.
- Reports separate deletion counts for all seven cleanup operations.

A database failure rolls back the affected transaction without
reversing previously committed batches. The command can be
executed again to resume cleanup safely.

Temporarily locked records may remain after a maintenance
execution and become eligible for a subsequent execution.

The command is repeatable. Running it again after all eligible
records have been removed reports zero deletions.

Authentication, credential expiration, session revocation, and
rate-limit enforcement remain independent of maintenance execution.
Delayed cleanup does not extend credential validity or reactivate
revoked sessions.

#### Scheduled execution

Production deployments should execute authentication maintenance
hourly using an external scheduler, such as cron, a systemd timer,
or an equivalent deployment scheduling facility.

The application does not start an internal maintenance scheduler.
API worker processes and application restarts do not control
maintenance scheduling.

For example, a Linux deployment using cron may configure:

```cron
0 * * * * cd /opt/restling-server && /opt/restling-server/.venv/bin/restling-admin cleanup-auth
```

The example assumes that the application and its virtual environment
are installed at the specified paths. Adapt these paths and the
execution environment to the actual deployment.

The scheduled process must:

- Run under a trusted operating-system service account.
- Use the intended server database and validated configuration.
- Have access to the required runtime environment and secrets.
- Capture command output and monitor unsuccessful executions.
- Avoid exposing database credentials or authentication secrets
  in scheduler configuration or logs.

Overlapping executions are rejected by the database advisory lock,
including executions initiated from different application hosts
against the same database.

Operators should investigate repeated maintenance failures and
monitor database growth. Reducing retention settings may make
additional historical records permanently eligible for deletion.

Audit retention must be configured according to the deployment's
security, operational, and applicable record-retention requirements.

### Security and operational safeguards

- Run the administrator CLI only in a trusted server environment.
- Never include administrator passwords in command arguments.
- Manual activation links are sensitive bearer credentials.
  Share them securely and avoid captured terminal output,
  CI logs, and command-output recordings.
- Activation links must not appear in SMTP-mode CLI output.
- SMTP delivery failures do not automatically switch to
  manual mode. The administrator may reissue an invitation.
- SMTP submission does not guarantee inbox delivery.
- Concurrent invitation reissues may deliver messages
  out of order; only the latest valid link remains usable.
- The current CLI does not implement a separate failed-login
  rate limiter. Restrict CLI execution to trusted operators.
- The `/activate` URL is a planned client activation page.
  It is not yet implemented by Restling Server. The existing
  activation API is `POST /api/v1/auth/activate`.

The CLI currently invites existing pending accounts;
it does not create new users.

## Account Deletion

System administrators can permanently delete user accounts
through the following authenticated API endpoint:

`DELETE /api/v1/users/{user_id}`

The request requires a valid administrator access token and
does not require a request body.

| HTTP status | Error code | Description |
| --- | --- | --- |
| `204` | — | Account permanently deleted |
| `401` | `UNAUTHORIZED` | Missing, invalid, or expired authentication |
| `403` | `FORBIDDEN` | Administrator privileges are required |
| `404` | `USER_NOT_FOUND` | Target account does not exist |
| `409` | `LAST_ADMINISTRATOR` | Deletion would remove the last active administrator |
| `422` | `VALIDATION_ERROR` | Invalid request data |

### Deletion safeguards

- Pending, active, and suspended accounts can be deleted.
- Account suspension is not a prerequisite for deletion.
- Ordinary users cannot delete their own or other accounts.
- Administrators can delete their own accounts only when
  another active system administrator remains.
- Concurrent lifecycle operations cannot remove the last
  active system administrator.
- Authentication is revalidated after acquiring the required
  account and session locks.

### Authentication data and audit retention

Successful account deletion atomically removes:

- The user account.
- Login sessions and access tokens.
- Refresh-token history.
- Account activation, password-reset, and email-change tokens.
- Session-recovery credentials.
- Account-specific email-change delivery attempts.

Historical security audit records and independent
password-reset abuse-prevention records are preserved.

Successful deletion records the `user.deleted` audit event
within the deletion transaction.

Authenticated deletion attempts denied because of insufficient
privileges, an unknown target account, or last-administrator
protection record a `user.deletion.denied` event.

The denial reason is stored in audit metadata as one of:

- `forbidden`
- `user_not_found`
- `last_administrator`

Denied-operation audit records are persisted separately after
the rejected deletion transaction has rolled back.

Unauthenticated requests do not generate deletion-specific
audit records. Audit persistence failures are not silently
suppressed.

### Account recreation

A deleted email address can be used to create a new account.

The recreated account receives a new user UUID and does not
inherit the deleted account's password, sessions, credentials,
or historical identity.

Historical audit records retain the original account UUID.

### Current scope

Account deletion currently covers the users feature and its
dependent authentication records.

Future resource-ownning features must extend deletion safeguards
to enforce their ownership, retention, and referential-integrity
requirements before permanent account deletion is permitted.


## Documentation

- [Architecture](ARCHITECTURE.md)
- [Technical Requirements](TECHNICAL_REQUIREMENTS.md)
- [Coding Standards](CODING_STANDARDS.md)
- [User and Role Management](docs/architecture/USER_ROLE_MANAGEMENT.md)

## Status

Early development. The architecture and feature requirements will evolve as implementation progresses.
