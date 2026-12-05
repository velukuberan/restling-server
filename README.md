# Restling Server

Restling Server is the multi-user backend for Restling, an API-client application.

It supports centrally hosted and privately self-hosted deployments using the same application architecture, PostgreSQL persistence, and REST API contracts.

The server provides account management, authentication, session management, and administrative operations. Projects, collections, environments, resource-scoped authorization, and synchronization are introduced progressively.

Restling Server is independent of the Restling client's HTTP request-execution engine and local SQLite implementation.

## Project Status

The RS-003 user-management implementation establishes the server's identity and authentication foundation. All eight approved remediation findings are implemented and the scoped local operational smoke tests passed. Development acceptance covers 27 of 30 original criteria; three remain intentionally deferred. Comprehensive API validation, frontend integration and deployment verification remain outstanding.

### Implemented capabilities

- PostgreSQL persistence and Alembic-managed migrations.
- Initial administrator bootstrap.
- Administrator-controlled account provisioning.
- SMTP and manual account invitations.
- Account activation and invitation replacement.
- Account suspension, restoration, and permanent deletion.
- Authentication-eligible-administrator protection.
- User profile management.
- Argon2id password hashing and password-policy enforcement.
- Dummy password verification for unknown accounts and accounts without password hashes (DEC-001).
- Email-based authentication.
- Opaque access and refresh credentials.
- Refresh-token rotation and replay detection.
- Persistent login-session management and revocation.
- Configurable active-session limits.
- Restricted session-limit recovery.
- Authenticated password changes.
- SMTP-based and administrator-assisted password recovery.
- Independent mandatory password-reset enforcement.
- Self-service email-address verification.
- Administrative email-address management.
- Password-recovery and email-change abuse protection.
- Security audit recording and retention.
- SQLAlchemy bound statement-parameter redaction in the shared database engine.
- Authentication-data maintenance through a dedicated administrator CLI.
- Automated unit, API, CLI, and PostgreSQL integration tests.

### Outstanding acceptance work

All eight approved RS-003 remediation findings have been implemented.
The 1,331-test regression suite and six local operational smoke tests passed,
with additional successful SMTP password recovery. Remaining operational
checks and their development acceptance disposition are recorded in
[`OPERATIONAL_VALIDATION.md`](OPERATIONAL_VALIDATION.md), section 7.1.
Comprehensive API and frontend validation and production deployment verification
remain outstanding.

Detailed remediation status is maintained in
[`docs/architecture/USER_ROLE_MANAGEMENT.md`](docs/architecture/USER_ROLE_MANAGEMENT.md).

### Deferred implementation

The following work is tracked in [`DEFERRED_WORK.md`](DEFERRED_WORK.md):

- DW-001 — Application-level login rate limiting.
- DW-002 — Administrative audit-log retrieval API.
- DW-003 — Users-feature architectural refinement.
- DW-004 — Invitation delivery reliability and retry semantics.

Projects, collections, environments, project-scoped authorization, and synchronization remain future development milestones.

## Technology Stack

| Area | Technology |
| --- | --- |
| Language | Python 3.13+ |
| HTTP API | FastAPI |
| Database | PostgreSQL |
| ORM and database access | SQLAlchemy 2.x, synchronous |
| PostgreSQL driver | psycopg 3 |
| Database migrations | Alembic |
| Configuration | Pydantic Settings |
| Password hashing | Argon2id |
| Entity identifiers | UUIDv7 |
| Dependency management | uv |
| Linting and formatting | Ruff |
| Static type checking | Pyright |
| Testing | pytest |

Detailed technology requirements are maintained in [`TECHNICAL_REQUIREMENTS.md`](TECHNICAL_REQUIREMENTS.md).

## Getting Started

### Prerequisites

- Python 3.13 or a compatible version.
- [uv](https://docs.astral.sh/uv/) for Python and dependency management.
- A running PostgreSQL instance.
- GNU Make, or the ability to execute the equivalent development commands directly.

SMTP is optional. It is required only for workflows that depend on email delivery.

### 1. Clone the repository

```bash
git clone https://github.com/velukuberan/restling-server.git
cd restling-server
```

### 2. Install dependencies

```bash
uv python install 3.13
uv sync
```

The committed `uv.lock` file ensures reproducible dependency installation. Update and commit it whenever project dependencies change.

### 3. Prepare PostgreSQL

Create a dedicated local development database and database role.

For example, from a privileged local PostgreSQL administration session:

```sql
CREATE ROLE restling WITH LOGIN;
```

Set a password interactively using the PostgreSQL `psql` command:

```text
\password restling
```

Create the local development database:

```sql
CREATE DATABASE restling_dev OWNER restling;
```

For PostgreSQL integration testing, the dedicated local testing role must also have permission to create and remove its test databases:

```sql
ALTER ROLE restling CREATEDB;
```

The `CREATEDB` privilege is intended for trusted local development and integration testing. Do not grant it to a production application role merely to support development tests.

Adapt the role and database names where appropriate. The integration-test fixtures require the configured development database name to be `restling_dev`.

### 4. Configure the application

Create the local environment configuration:

```bash
cp -n .env.example .env
```

If .env already exists, preserve it and reconcile any missing settings against .env.example.

Update the database settings to match the local PostgreSQL installation:

```dotenv
POSTGRES_HOST=127.0.0.1
POSTGRES_PORT=5432
POSTGRES_DB=restling_dev
POSTGRES_USER=restling
POSTGRES_PASSWORD=your-local-password
```

Set a trusted public application URL where credential-bearing links are required:

```dotenv
RESTLING_PUBLIC_URL=http://localhost:8000
```

The `.env.example` file documents the available environment settings and their default values.

Never commit actual database passwords, SMTP credentials, or other operational secrets.

### 5. Apply database migrations

```bash
uv run alembic upgrade head
```

Inspect the migration state:

```bash
uv run alembic current
uv run alembic heads
uv run alembic check
```

Database migrations must be applied to the intended database before running application code that depends on them.

Production deployments must treat migrations as a controlled deployment activity.

### 6. Run quality checks

```bash
make check
```

A compatible local PostgreSQL installation and the required testing privileges must be available when running the complete test suite.

### 7. Start the development server

```bash
make run
```

Alternatively:

```bash
uv run uvicorn restling_server.main:app --reload
```

The development server is available at:

| Resource | URL |
| --- | --- |
| Process health check | http://127.0.0.1:8000/health |
| Database readiness check | http://127.0.0.1:8000/ready |
| Interactive API documentation | http://127.0.0.1:8000/docs |
| OpenAPI specification | http://127.0.0.1:8000/openapi.json |
| Alternative API documentation | http://127.0.0.1:8000/redoc |

The `/health` endpoint reports application process liveness. It does not establish database readiness.

The independent `/ready` endpoint verifies PostgreSQL connectivity and basic SQL execution.

### 8. Bootstrap the first administrator

With the database configured and migrated, run:

```bash
uv run restling-admin bootstrap
```

The command prompts for an email address, display name, and password.

The administrator is created in the active state without requiring email activation.

The initial administrator can subsequently authenticate through the normal login API.

Public self-registration and web-based initial administrator provisioning are outside the RS-003 scope.

## Development Commands

Run:

```bash
make help
```

The available development commands are:

| Command | Purpose |
| --- | --- |
| `make help` | Display available commands |
| `make run` | Start the development FastAPI server |
| `make test` | Run pytest |
| `make lint` | Check Ruff linting |
| `make format` | Format Python code |
| `make format-check` | Validate formatting |
| `make type-check` | Run Pyright |
| `make lock-check` | Verify the dependency lockfile |
| `make check` | Run all quality checks |
| `make db-upgrade-local` | Apply migrations to the configured local development and test databases |

Equivalent quality checks can be run directly:

```bash
uv lock --check
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```

### Local database migrations

For the configured local development database:

```bash
uv run alembic upgrade head
```

The convenience command:

```bash
make db-upgrade-local
```

applies migrations to both `restling_dev` and `restling_test`.

The command requires a loopback PostgreSQL host and `restling_dev` as the configured database name.

Both databases must exist when using this convenience command.

The PostgreSQL integration-test fixtures use independently generated temporary databases and do not require the fixed `restling_test` database.

Inspect migration history using:

```bash
uv run alembic history
```

Do not run local development migration commands against production databases.

## Testing

Restling Server uses pytest for automated behavioral, API, CLI, and database integration testing.

Run the complete test suite:

```bash
uv run pytest
```

Run tests with verbose output:

```bash
uv run pytest -v
```

Run unit tests:

```bash
uv run pytest tests/unit
```

Run integration tests:

```bash
uv run pytest tests/integration
```

Run all quality checks before submitting changes:

```bash
make check
```

### PostgreSQL Integration Tests

Restling Server uses real PostgreSQL databases for integration testing.

The fixtures in `tests/integration/conftest.py` use the following isolation strategy:

1. Create a temporary PostgreSQL template database for each pytest session.
2. Apply all Alembic migrations to the template once.
3. Clone the migrated template into a separate database for each integration test.
4. Drop each test database after its test completes.
5. Drop the template database when the pytest session finishes.

This ensures database isolation while avoiding repeated migrations.

#### Requirements

- A running local PostgreSQL server.
- PostgreSQL credentials with permission to create databases (`CREATEDB`) and drop databases owned by the test role.
- A local `.env` configuration containing:

```dotenv
POSTGRES_HOST=127.0.0.1
POSTGRES_PORT=5432
POSTGRES_DB=restling_dev
POSTGRES_USER=restling
POSTGRES_PASSWORD=your-local-password
```

Use a dedicated development/testing database role. Never use production credentials for integration tests.

The fixtures require `POSTGRES_DB=restling_dev` and a loopback PostgreSQL host (`localhost`, `127.0.0.1`, or `::1`).

Tests automatically create temporary databases with generated names such as `restling_test_<uuid>`. These databases are deleted during normal fixture teardown.

**Safety:** The fixtures execute PostgreSQL `CREATE DATABASE` and `DROP DATABASE` statements. They must only run against a trusted local testing server.

If pytest is forcibly terminated, temporary databases may remain and require manual inspection and cleanup.

CI environments must provide a compatible PostgreSQL instance, database privileges, and configuration before running integration tests.

Detailed implementation and testing conventions are maintained in [`CODING_STANDARDS.md`](CODING_STANDARDS.md).

## Application Configuration

Application configuration is loaded from environment variables and the configured local `.env` file.

The canonical configuration example is [`.env.example`](.env.example).

Invalid configuration prevents application startup, online migrations, and
administrator CLI operations. Operational diagnostics omit raw configuration
inputs and report a generic configuration error.

### Database configuration

| Environment variable | Development example |
| --- | --- |
| `POSTGRES_HOST` | `127.0.0.1` |
| `POSTGRES_PORT` | `5432` |
| `POSTGRES_DB` | `restling_dev` |
| `POSTGRES_USER` | `restling` |
| `POSTGRES_PASSWORD` | Deployment-specific secret |
| `RESTLING_DATABASE_CONNECT_TIMEOUT_SECONDS` | `3` |
| `RESTLING_DATABASE_POOL_TIMEOUT_SECONDS` | `3` |
| `RESTLING_DATABASE_READINESS_TIMEOUT_SECONDS` | `2` |

The connection establishment timeout must be at least two seconds (libpq minimum).
Pool acquisition and readiness statement timeouts must be positive integers;
the readiness timeout must not exceed 2,147,483 seconds (PostgreSQL's millisecond limit).
Connection and pool timeouts apply to the shared engine, including CLI and migration
connections. The statement timeout applies only within the readiness transaction.

Use appropriately restricted database credentials for each environment.

### Authentication and credential configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `RESTLING_INVITATION_EXPIRY_HOURS` | `24` | Account activation credential lifetime |
| `RESTLING_ACCESS_TOKEN_EXPIRY_MINUTES` | `15` | Access-token lifetime |
| `RESTLING_REFRESH_SESSION_EXPIRY_DAYS` | `7` | Absolute refresh-session lifetime |
| `RESTLING_MAX_ACTIVE_SESSIONS` | `2` | Maximum active sessions per user |
| `RESTLING_SESSION_RECOVERY_EXPIRY_MINUTES` | `5` | Restricted session-recovery credential lifetime |
| `RESTLING_PASSWORD_RESET_EXPIRY_MINUTES` | `30` | Password-reset credential lifetime |
| `RESTLING_EMAIL_CHANGE_EXPIRY_MINUTES` | `30` | Email-change verification credential lifetime |

These settings must be positive integers.

Authentication credentials use explicit expiration timestamps. Scheduled maintenance does not determine credential validity.

### Password-recovery abuse controls

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS` | `60` | Minimum interval between recovery attempts for the same email |
| `RESTLING_PASSWORD_RESET_EMAIL_HOURLY_LIMIT` | `5` | Maximum attempts per email within a rolling hour |
| `RESTLING_PASSWORD_RESET_IP_HOURLY_LIMIT` | `20` | Maximum attempts per source IP within a rolling hour |

All settings must be positive integers.

Recovery-attempt records are persisted in PostgreSQL and coordinated across concurrent requests and application workers.

### Email-change abuse controls

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `RESTLING_EMAIL_CHANGE_COOLDOWN_SECONDS` | `60` | Cooldown between successful requests |
| `RESTLING_EMAIL_CHANGE_HOURLY_LIMIT` | `5` | Maximum successful requests per user within a rolling hour |
| `RESTLING_EMAIL_CHANGE_SMTP_ATTEMPT_HOURLY_LIMIT` | `10` | Maximum SMTP delivery attempts per user within a rolling hour |

All settings must be positive integers.

Failed SMTP deliveries count toward the delivery-attempt limit.

### Authentication retention configuration

Authentication retention settings are described in the **Authentication Maintenance and Scheduled Cleanup** section.

### Trusted application URL

Set the trusted public application URL in `.env`:

```dotenv
RESTLING_PUBLIC_URL=http://localhost:8000
```

This URL is used to construct account activation, password-reset, and email-change verification links.

Production application URLs must use HTTPS.

Plain HTTP is permitted only for supported loopback development addresses.

The configured URL must identify the intended client-facing application. It must not contain embedded credentials, arbitrary query strings, or fragments.

The server constructs credential-bearing links from trusted configuration rather than arbitrary incoming request headers.

The corresponding browser-facing activation, password-reset, and email-verification pages belong to the client integration. The REST API provides the credential-validation and completion operations.

For example, `/activate` is a client-facing activation page, not an endpoint implemented by Restling Server. The corresponding server API is `POST /api/v1/auth/activate`.

When testing the API independently of the client, extract the one-time credential from the generated activation link and submit it through the activation API using the documented request schema.

## SMTP Configuration

Restling Server supports deployments with and without SMTP.

SMTP is used for:

- Account invitations.
- Self-service password recovery.
- Self-service email-address verification.
- Applicable security notifications.

Administrator-assisted manual invitations and password recovery remain available without SMTP.

### Local SMTP testing with Mailpit

For an independently running local Mailpit instance:

```dotenv
RESTLING_SMTP_HOST=localhost
RESTLING_SMTP_PORT=1025
RESTLING_SMTP_SECURITY=none
RESTLING_SMTP_FROM_EMAIL=restling@example.com
```

Mailpit's default web interface is available at:

http://localhost:8025

Unencrypted SMTP is permitted only for supported local loopback connections without SMTP authentication.

Mailpit is an external development dependency and is not started automatically by Restling Server.

### Production SMTP

An example configuration using STARTTLS:

```dotenv
RESTLING_SMTP_HOST=smtp.example.com
RESTLING_SMTP_PORT=587
RESTLING_SMTP_SECURITY=starttls
RESTLING_SMTP_USERNAME=restling@example.com
RESTLING_SMTP_PASSWORD=your-smtp-password
RESTLING_SMTP_FROM_EMAIL=restling@example.com
```

Use the actual SMTP provider's hostname, port, authentication requirements, and supported transport-security mode.

Production SMTP connections must use STARTTLS or TLS.

When SMTP authentication is configured, the username and password must be supplied together.

Do not commit SMTP credentials to source control.

### Operating without SMTP

Leave `RESTLING_SMTP_HOST` unset to operate without SMTP.

In this mode:

- Initial administrator bootstrap remains available.
- Account invitations can be delivered manually.
- Administrator-assisted password recovery remains available.
- Administrative email-address changes remain available.
- Pending-account email correction can use manual invitation delivery.
- Self-service password recovery requiring email delivery is unavailable.
- Self-service email-address verification is unavailable.

Unrelated authentication and account-management operations remain available.

SMTP delivery failures do not automatically switch an operation to manual credential delivery.

Successful SMTP submission does not guarantee that the message reaches the recipient's inbox.

## Administrator CLI

Restling Server provides the `restling-admin` command for privileged server-side operations.

Inspect available commands:

```bash
uv run restling-admin --help
```

### Initial administrator

Create the first administrator interactively:

```bash
uv run restling-admin bootstrap
```

The command prompts for an email address, display name, and password.

Bootstrap is only available before the initial administrator has been created.

The operation does not require SMTP.

### Account invitations

An existing pending account can be invited using:

```bash
uv run restling-admin invite --user user@example.com
```

The command prompts for an administrator's email and password.

The administrator must:

- Be active.
- Have the `administrator` system role.
- Not be subject to a mandatory password-reset restriction.

With SMTP configured, Restling Server submits the invitation by email.

Without SMTP, the command displays a one-time activation link for secure manual delivery.

To explicitly request manual delivery:

```bash
uv run restling-admin invite \
    --user user@example.com \
    --manual
```

The invitation expiry is controlled by `RESTLING_INVITATION_EXPIRY_HOURS`, with a default of 24 hours.

Reissuing an invitation invalidates earlier unused activation credentials for that account.

The CLI invites existing pending accounts. It does not create ordinary user accounts.

Create ordinary user accounts through the authorized account-provisioning API.

### Authentication maintenance

Run:

```bash
uv run restling-admin cleanup-auth
```

This command removes obsolete authentication records and historical audit records according to their retention policies.

The command does not require an authenticated application session. Access must be restricted through the trusted server operating environment and database credentials.

See **Authentication Maintenance and Scheduled Cleanup** for execution and scheduling requirements.

### CLI security safeguards

- Run administrator commands only in a trusted server environment.
- Never include administrator passwords in command arguments.
- Treat manually displayed activation links as sensitive bearer credentials.
- Share activation links securely.
- Avoid capturing sensitive terminal output in CI logs or command-output recordings.
- Activation links must not appear in SMTP-mode CLI output.
- SMTP delivery failures do not automatically switch to manual mode.
- An administrator may reissue an invitation after a delivery failure.
- Concurrent invitation reissues may deliver messages out of order; only the latest valid link remains usable.
- The CLI does not implement a separate failed-login rate limiter. Restrict CLI execution to trusted operators.

## REST API

Restling Server exposes versioned application APIs under `/api/v1`.

The generated OpenAPI documentation is available at `/docs`.

Use the OpenAPI specification for the current endpoint list, request fields, response schemas, validation constraints, and authentication requirements.

### Authentication

Authenticate using the registered email address and password:

```bash
curl --request POST \
    http://127.0.0.1:8000/api/v1/auth/login \
    --header 'Content-Type: application/json' \
    --data '{
        "email": "user@example.com",
        "password": "example-development-password"
    }'
```

Use only disposable development credentials in command examples. Avoid entering real passwords into commands that may be stored in shell history.

Successful login returns opaque access and refresh credentials.

Supply the access credential as a bearer token when calling protected endpoints:

```bash
curl --request GET \
    http://127.0.0.1:8000/api/v1/users/me \
    --header "Authorization: Bearer ${ACCESS_TOKEN}"
```

Set `ACCESS_TOKEN` securely to the access credential returned by the login operation.

Do not include real bearer credentials in shared command output, screenshots, issue reports, or logs.

### Core authentication endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/v1/auth/login` | Authenticate and create a login session |
| POST | `/api/v1/auth/activate` | Activate an invited account |
| POST | `/api/v1/auth/refresh` | Rotate refresh credentials |
| POST | `/api/v1/auth/logout` | Revoke the current session |
| POST | `/api/v1/auth/forgot-password` | Request SMTP-based password recovery |
| POST | `/api/v1/auth/reset-password` | Complete password recovery |
| POST | `/api/v1/auth/verify-email-change` | Complete email-address verification |
| GET | `/api/v1/auth/session-recovery/sessions` | List eligible sessions using restricted recovery credentials |
| POST | `/api/v1/auth/session-recovery/complete` | Replace a selected session |

### Account-management capabilities

The users API provides authorized operations for:

- Account provisioning and listing.
- Self-service profile access and updates.
- Administrative profile updates.
- Invitation issuance and replacement.
- Pending-account email correction.
- Administrative email-address changes.
- Password changes and administrator-assisted password recovery.
- Account suspension and restoration.
- Self-service and administrative session management.
- Permanent account deletion.

Refer to the generated OpenAPI documentation for the complete users API contract.

Public account registration is not supported.

### Error responses

Application errors use a structured envelope:

```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable error message."
  }
}
```

Clients should use the stable error code for programmatic handling rather than relying on exact human-readable message text.

Detailed endpoint-specific status codes and error semantics belong to the API contract.

## Account and Credential Workflows

The following sections provide a practical overview of available user-management workflows.

The authoritative subsystem policies and security invariants are maintained in [`docs/architecture/USER_ROLE_MANAGEMENT.md`](docs/architecture/USER_ROLE_MANAGEMENT.md).

### Account provisioning and activation

1. An authorized system administrator creates a pending account.
2. An activation invitation is delivered through SMTP or secure manual delivery.
3. The invited user submits the activation credential and a valid password to the activation API.
4. Successful activation consumes the credential and changes the account to active.
5. The user authenticates through the ordinary login API.

Activation does not automatically create a login session.

Expired or superseded invitations cannot activate an account.

Administrators may issue replacement invitations for pending accounts.

### Password policy

The current password policy:

- Requires between 15 and 64 characters.
- Permits spaces, passphrases, Unicode, and special characters.
- Does not require mandatory character classes.
- Rejects passwords included in the selected offline password blocklist.
- Uses Argon2id password hashing.

The same policy applies to administrator bootstrap, activation, password changes, and password recovery.

### Authenticated password changes

An eligible authenticated user may change their own password after verifying their current password.

Successful password change revokes all existing login sessions and invalidates applicable outstanding security credentials.

The user must authenticate again using the new password.

### Password recovery

Password recovery supports:

- SMTP delivery to the registered email address.
- Administrator-assisted manual reset-link delivery.

SMTP-based recovery requests use non-enumerating responses when the recovery capability is available.

When email recovery is unavailable, the server does not falsely promise email delivery.

Password-reset credentials expire after 30 minutes by default.

Successful password recovery:

- Stores the new password hash.
- Clears any password-reset-required restriction.
- Revokes existing sessions.
- Invalidates applicable outstanding credentials.
- Consumes the reset credential.

The user must authenticate again after completing password recovery.

Issuing an administrator-assisted reset link alone does not revoke existing valid sessions or impose a mandatory password-reset restriction.

The independent administrative mandatory-reset operation is implemented under F-07:

`POST /api/v1/users/{user_id}/require-password-reset`

An authorized administrator may require a reset for an active or suspended
account, subject to the last authentication-eligible administrator safeguard.
A successful request returns HTTP 204, revokes existing sessions and applicable
outstanding credentials, and blocks ordinary login until password recovery
succeeds. The operation does not itself issue a reset link.

### Email-address changes

A user's immutable identifier does not change when their email address changes.

#### Self-service email change

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/v1/users/me/email-change` | Request verification of a new email address |
| POST | `/api/v1/auth/verify-email-change` | Complete email-address verification |
| DELETE | `/api/v1/users/me/email-change` | Cancel outstanding email-change verification credentials |

The authenticated user verifies their current password and requests a new email address.

A verification link is delivered to the new email address.

The existing login email and valid sessions remain unchanged until verification succeeds.

Outstanding verification credentials may be replaced or cancelled through the supported operations.

Verification credentials expire after 30 minutes by default.

Successful verification updates the login email, revokes all existing sessions, invalidates outstanding password-reset, email-change, and session-recovery credentials, and records the applicable audit event.

The user must authenticate again using the new email address.

Notification of the previous email address is performed on a best-effort basis. Notification failure does not reverse a completed email change.

#### Administrator-assisted email change

| Method | Endpoint | Purpose |
| --- | --- | --- |
| PATCH | `/api/v1/users/{user_id}/email` | Change an active or suspended account's email address |
| POST | `/api/v1/users/{user_id}/invitations/correct-email` | Correct a pending account's email address and replace its invitation |

An authorized system administrator may directly change the email address of an active or suspended account after verifying their own current password.

This workflow does not require verification through the new email mailbox.

The operation preserves the affected user's identifier and account status, revokes existing sessions, invalidates applicable outstanding credentials, and records the corresponding audit event.

Pending-account email corrections use the separate invitation-correction workflow, which invalidates the earlier invitation and issues a replacement.

An unchanged email address is treated as a no-op without unnecessary credential invalidation.

### Account suspension and restoration

System administrators may suspend and restore eligible accounts.

Suspension prevents authentication and invalidates existing sessions and applicable security credentials.

Restoration does not reactivate previously revoked sessions.

Restoration can require password reset through `require_password_reset` (default
`false`). An existing reset-required restriction is never silently cleared.
Normal restoration permits authentication with the existing password when no
restriction applies; security restoration blocks ordinary login until password
recovery succeeds. Mandatory reset enforcement is implemented under F-07.

The server prevents administrative lifecycle operations from removing the last authentication-eligible system administrator.

## Authentication and Session Management

Restling Server uses opaque access and refresh credentials.

Raw credentials are not stored in the database. Cryptographic credential digests are persisted instead.

The default access-token lifetime is 15 minutes.

The default absolute refresh-session lifetime is seven days.

Refresh-token rotation preserves the existing session and its absolute expiration timestamp.

Reuse of a consumed refresh credential results in revocation of the affected session.

Authentication and session state persist across ordinary application restarts.

### Active-session limits

The default maximum is two concurrent active sessions per user.

A login session represents a successful login event rather than a registered physical device.

When the active-session limit is reached, the server does not automatically revoke existing sessions.

Logging out and subsequently logging in creates a new login session.

### Session management

Users may inspect their own sessions and perform the supported session-revocation operations.

Authorized system administrators may inspect and revoke sessions belonging to other accounts through the administrative session-management API.

Revoking a session prevents subsequent use of its access and refresh credentials.

Historical session information may remain available according to the applicable retention policy.

### Session-limit recovery

When a user provides valid login credentials but has reached the configured active-session limit, the server returns `409 SESSION_LIMIT_REACHED` with a short-lived, restricted recovery credential.

The recovery credential authorizes only the following endpoints:

- `GET /api/v1/auth/session-recovery/sessions`
- `POST /api/v1/auth/session-recovery/complete`

The user can list their active sessions and select one to replace.

Recovery completion atomically:

1. Revokes the selected session.
2. Creates a replacement login session.
3. Issues ordinary authentication credentials.
4. Consumes the recovery credential.

No additional password submission or login request is required.

Recovery credentials:

- Expire after five minutes by default.
- Are stored only as cryptographic hashes.
- Cannot authorize ordinary authenticated API operations.
- Cannot be reused after successful recovery completion.
- Are invalidated by applicable account and security lifecycle operations.

### Recovery credential retention

Consumed, revoked, and expired recovery credentials are retained for 30 days by default, configurable through `RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS`.

Usable credentials are not eligible for cleanup.

Recovery credential cleanup is included in the scheduled authentication maintenance command.

Credential validity is enforced independently of cleanup execution.

## Account Deletion

System administrators can permanently delete user accounts through the authenticated API endpoint:

```text
DELETE /api/v1/users/{user_id}
```

The request requires a valid administrator access token and does not require a request body.

| HTTP status | Error code | Description |
| --- | --- | --- |
| `204` | — | Account permanently deleted |
| `401` | `UNAUTHORIZED` | Missing, invalid, or expired authentication |
| `403` | `FORBIDDEN` | Administrator privileges are required |
| `404` | `USER_NOT_FOUND` | Target account does not exist |
| `409` | `LAST_ADMINISTRATOR` | Deletion would remove the last authentication-eligible administrator |
| `422` | `VALIDATION_ERROR` | Invalid request data |

### Deletion safeguards

- Pending, active, and suspended accounts can be deleted.
- Account suspension is not a prerequisite for deletion.
- Ordinary users cannot delete their own or other accounts.
- Administrators can delete their own accounts only when another authentication-eligible system administrator remains.
- Concurrent lifecycle operations cannot remove the last authentication-eligible administrator.
- Authentication is revalidated after acquiring the required account and session locks.

### Authentication data and audit retention

Successful account deletion atomically removes:

- The user account.
- Login sessions and access credentials.
- Refresh-token history.
- Account activation, password-reset, and email-change credentials.
- Session-recovery credentials.
- Account-specific email-change delivery attempts.

Historical security audit records and independent password-reset abuse-prevention records are preserved.

Successful deletion records the `user.deleted` audit event within the deletion transaction.

Authenticated deletion attempts denied because of insufficient privileges, an unknown target account, or last-administrator protection record a `user.deletion.denied` event.

The denial reason is stored in audit metadata as one of:

- `forbidden`
- `user_not_found`
- `last_administrator`

Denied-operation audit records are persisted separately after the rejected deletion transaction has rolled back.

Unauthenticated requests do not generate deletion-specific audit records.

Audit persistence failures are not silently suppressed.

### Account recreation

A deleted email address can be used to create a new account.

The recreated account receives a new user UUID and does not inherit the deleted account's password, sessions, credentials, or historical identity.

Historical audit records retain the original account UUID.

### Current scope

Account deletion currently covers the users feature and its dependent authentication records.

Future resource-owning features must extend deletion safeguards to enforce their ownership, retention, and referential-integrity requirements before permanent account deletion is permitted.

## Security Auditing

Restling Server persists historical security audit records for implemented account-management and administrative operations.

Audit records retain applicable historical actor and target identifiers independently of account deletion.

Audit retention defaults to 365 days and is configurable.

Security audit coverage includes logout, individual self-service
session revocation, revocation of other sessions, revocation of
all sessions, and denied last-administrator suspension.

Successful self-service session revocation audit records are
persisted atomically with the corresponding credential mutations.

Account creation (including administrator bootstrap), account
activation, successful and failed password login, and login
restrictions are audited. Successful credential issuance and
its audit event commit together, while rejected login attempts
are audited independently after the authentication transaction ends.

A dedicated administrative audit-log retrieval API remains deferred under DW-002.

Audit records must not expose passwords, raw authentication credentials, credential digests, or unnecessary private information.

## Authentication Maintenance and Scheduled Cleanup

The administrator CLI provides a dedicated maintenance command for removing obsolete authentication records and historical security audit records.

Run the command from the configured server environment:

```bash
uv run restling-admin cleanup-auth
```

The command does not require an authenticated application session.

Access must be restricted through the trusted server operating environment and database credentials.

### Cleanup operations and retention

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

Retention eligibility is determined independently for each record category:

- Consumed one-time and session-recovery credentials are retained from their consumption timestamp.
- Revoked one-time and session-recovery credentials are retained from their revocation timestamp.
- Expired, unused, and unrevoked credentials are retained from their expiration timestamp.
- Expired access credentials are retained from their expiration timestamp.
- Inactive login sessions are retained from their revocation timestamp or, for unrevoked expired sessions, their expiration timestamp.
- Password-recovery attempts are retained from their creation timestamp for the greater of one hour or the configured password-recovery cooldown.
- Email-change SMTP delivery attempts are retained from their creation timestamp for one hour.
- Security audit records are retained from their creation timestamp.

Refresh-token replay history is retained with its associated login session. Deleting an obsolete login session also removes its dependent access credentials and refresh-token history.

Historical audit records remain independent of account existence.

Permanent account deletion does not bypass audit-log retention.

### Execution and concurrency safeguards

The maintenance command:

- Captures a single UTC timestamp for the entire execution.
- Processes records in bounded batches of up to 1,000 records.
- Uses an independent database transaction for each batch.
- Uses PostgreSQL row locking with `SKIP LOCKED` to avoid waiting for records locked by competing transactions.
- Acquires a PostgreSQL session-level advisory lock to prevent overlapping maintenance executions against the same database.
- Releases the advisory lock when execution completes or fails.
- Reports separate deletion counts for all seven cleanup operations.

A database failure rolls back the affected transaction without reversing previously committed batches.

The command can be executed again to resume cleanup safely.

Temporarily locked records may remain after a maintenance execution and become eligible for a subsequent execution.

The command is repeatable. Running it again after all eligible records have been removed reports zero deletions.

Authentication, credential expiration, session revocation, and rate-limit enforcement remain independent of maintenance execution.

Delayed cleanup does not extend credential validity or reactivate revoked sessions.

### Scheduled execution

Production deployments should execute authentication maintenance hourly using an external scheduler, such as cron, a systemd timer, or an equivalent deployment scheduling facility.

The application does not start an internal maintenance scheduler.

API worker processes and application restarts do not control maintenance scheduling.

For example, a Linux deployment using cron may configure:

```cron
0 * * * * cd /opt/restling-server && /opt/restling-server/.venv/bin/restling-admin cleanup-auth
```

The example assumes that the application and its virtual environment are installed at the specified paths.

Adapt these paths and the execution environment to the actual deployment.

The scheduled process must:

- Run under a trusted operating-system service account.
- Use the intended server database and validated configuration.
- Have access to the required runtime environment and secrets.
- Capture command output and monitor unsuccessful executions.
- Avoid exposing database credentials or authentication secrets in scheduler configuration or logs.

Overlapping executions are rejected by the database advisory lock, including executions initiated from different application hosts against the same database.

Operators should investigate repeated maintenance failures and monitor database growth.

Reducing retention settings may make additional historical records permanently eligible for deletion.

Audit retention must be configured according to the deployment's security, operational, and applicable record-retention requirements.

Actual external scheduler configuration and execution must be verified as part of operational acceptance.

## Production Deployment

Restling Server supports centrally hosted and privately self-hosted deployments.

Both deployment models use the same FastAPI application, PostgreSQL persistence, REST API contracts, and server-side security semantics.

Restling Desktop's local SQLite mode is a separate implementation.

### Deployment requirements

Before exposing a production deployment:

- Install the application and its locked dependencies.
- Configure the intended PostgreSQL database and restricted database credentials.
- Supply validated application configuration and operational secrets.
- Apply the required database migrations.
- Configure HTTPS.
- Configure trusted public application URLs.
- Bootstrap the first system administrator where required.
- Configure SMTP where email delivery is needed.
- Enforce authentication and credential-recovery abuse protection.
- Configure trusted reverse proxies where applicable.
- Configure external authentication-maintenance scheduling.
- Establish appropriate database backup and recovery procedures.
- Verify application startup, shutdown, and failure behavior.

Do not use development auto-reload processes for production deployment.

Worker counts, connection pool sizing, infrastructure topology, monitoring tools, and backup implementation remain deployment-specific decisions.

Follow [`OPERATIONAL_VALIDATION.md`](OPERATIONAL_VALIDATION.md) before accepting production traffic.

### Production authentication rate limiting

Production deployments must enforce rate limiting and request-abuse protection for authentication and credential-recovery endpoints at a trusted reverse proxy or API gateway.

This includes:

- `POST /api/v1/auth/login`
- `POST /api/v1/auth/activate`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/forgot-password`
- `POST /api/v1/auth/reset-password`
- `POST /api/v1/auth/verify-email-change`
- `GET /api/v1/auth/session-recovery/sessions`
- `POST /api/v1/auth/session-recovery/complete`
- Other sensitive authentication, credential-management, and session-management endpoints.

Rate limiting must be applied before requests reach the FastAPI application.

Configure appropriate request thresholds, burst limits, and responses for excessive requests based on the deployment environment.

Application-level password-recovery and email-change abuse controls supplement this protection.

Recovery-attempt and email-change delivery-attempt information is persisted in PostgreSQL and coordinated across concurrent requests and application workers.

General application-level login rate limiting remains deferred under DW-001.

Application-level rate limiting does not replace reverse-proxy or API-gateway protection.

### Trusted client IP addresses

Restling Server uses the client address resolved by the ASGI server for IP-based abuse prevention.

The application does not directly trust client-supplied `X-Forwarded-For`, `X-Real-IP`, or `Forwarded` headers.

Client IP addresses are validated and normalized before being used for rate limiting.

Missing or invalid client addresses must not be replaced with arbitrary fallback addresses.

#### Direct deployment

When running without a reverse proxy, disable proxy-header processing explicitly:

```bash
uv run uvicorn restling_server.main:app \
    --no-proxy-headers
```

This ensures the application uses the actual connection address rather than client-supplied forwarding headers.

This example demonstrates client-address handling. A production deployment must still satisfy secure transport and gateway-level abuse-protection requirements.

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

### Security considerations

- Trust only explicitly configured reverse proxies.
- Do not blindly trust client-supplied forwarding headers.
- Do not expose application listeners through paths that bypass production gateway protections.
- Verify trusted-proxy configuration before accepting production traffic.
- Do not rely on application-local, in-memory rate-limit counters for multi-worker deployments.
- Avoid logging passwords, password hashes, authentication credentials, credential digests, and complete credential-bearing URLs.
- Protect configuration-validation and database diagnostic output from sensitive-information disclosure.
- Use TLS for externally exposed production HTTP traffic.
- Keep credential expiry and revocation independent of scheduled maintenance.
- Treat rate limiting as a supplement to credential expiration, single-use enforcement, and credential validation.

### Health and readiness

The process-liveness endpoint is available at:

```text
GET /health
```

Process liveness must not be interpreted as proof that PostgreSQL is reachable or that the deployment is ready to serve database-backed operations.

The independent database-readiness endpoint is available at:

```text
GET /ready
```

It requires no authentication. A successful probe returns HTTP 200:

```json
{"status": "ready", "service": "restling-server"}
```

An unavailable database returns HTTP 503:

```json
{"error": {"code": "DATABASE_UNAVAILABLE", "message": "Database is unavailable."}}
```

Both responses use `Cache-Control: no-store`. The probe uses the application-managed
engine, executes `SELECT 1` with a transaction-local statement timeout, releases its
connection and retries naturally on the next request. It does not validate migrations
or schema consistency. Database exception details are not returned to the caller.

Connection establishment, pool acquisition and readiness statement timeouts are
configurable (defaults: 3, 3 and 2 seconds). These are separate limits, not a hard
end-to-end HTTP deadline: network stalls, DNS, pool pre-ping and setup/cleanup may
extend the response time. Configure deployment-level probe deadlines and monitoring
frequency accordingly. See `OPERATIONAL_VALIDATION.md`.

### Operational verification

Automated regression tests do not establish complete deployment readiness.

Operational verification must address:

- Database configuration and migrations.
- Application startup and shutdown.
- Authentication persistence across restarts.
- Database interruption and recovery.
- Credential expiry and revocation.
- SMTP-enabled and SMTP-free workflows.
- External maintenance scheduling.
- Trusted proxy configuration.
- Sensitive-information protection.
- Database backup and recovery.

The operational acceptance procedures are maintained in [`OPERATIONAL_VALIDATION.md`](OPERATIONAL_VALIDATION.md).

## Architecture

Restling Server uses a feature-oriented modular monolith.

The application is organized around cohesive features with explicit responsibility boundaries.

```text
HTTP adapter       CLI adapter
     |                  |
     +--------+---------+
              |
              v
      Feature application
       operations / rules
              |
              v
     Feature persistence
          operations
              |
              v
      SQLAlchemy / PostgreSQL
```

The current implemented feature is `users/`, supported by shared application infrastructure in `core/`.

Application operations own business invariants, authorization decisions, workflow orchestration, and write transaction boundaries.

HTTP and CLI adapters are responsible for their respective external interfaces rather than feature-specific business rules.

The users-feature architectural refinement remains deferred under DW-003.

Detailed architecture, dependency direction, module ownership, and architectural change-control requirements are maintained in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Documentation

### Governing documentation

| Document | Purpose |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | Module boundaries, ownership, dependency direction, and architectural decisions |
| [Technical Requirements](TECHNICAL_REQUIREMENTS.md) | Selected technologies, technical constraints, and required capabilities |
| [Coding Standards](CODING_STANDARDS.md) | Implementation conventions, typing, testing, and quality requirements |
| [README](README.md) | Project overview, setup, development, and operational guidance |

When these documents conflict, their established precedence applies.

### Supporting documentation

| Document | Purpose |
| --- | --- |
| [User and Role Management](docs/architecture/USER_ROLE_MANAGEMENT.md) | Identity, account lifecycle, authentication, and authorization policies |
| [Architecture Decision Record](ARCHITECTURE_DECISION_RECORD.md) | Significant engineering decisions, rationale, alternatives, and consequences |
| [Deferred Work](DEFERRED_WORK.md) | Intentionally postponed implementation and architectural refinement |
| [Operational Validation](OPERATIONAL_VALIDATION.md) | Operational acceptance and deployment verification procedures |
| [Client Integration Testing](CLIENT_INTEGRATION_TESTING.md) | Postman and frontend integration acceptance scenarios |
| [Environment Configuration](.env.example) | Supported environment settings and configuration examples |

### API documentation

When the application is running:

- Swagger UI: `/docs`
- OpenAPI specification: `/openapi.json`
- ReDoc: `/redoc`

The generated OpenAPI specification documents the current implemented HTTP API contracts.

## Development Direction

Restling Server evolves incrementally.

The immediate priorities are:

1. Preserve the RS-003 development acceptance baseline and track outstanding operational verification.
2. Preserve the verified automated regression baseline.
3. Validate the complete user-management API through an API client.
4. Continue initial frontend integration and record evidence in [`CLIENT_INTEGRATION_TESTING.md`](CLIENT_INTEGRATION_TESTING.md).
5. Undertake the agreed users-feature architectural refinement.
6. Establish project ownership, membership, and resource-authorization requirements.
7. Introduce projects, collections, environments, and synchronization progressively.

New features must preserve the existing application architecture, security invariants, and public contracts unless a deliberate change has been reviewed and approved.

Avoid speculative abstractions and infrastructure. Introduce additional complexity only when concrete implementation requirements justify it.
