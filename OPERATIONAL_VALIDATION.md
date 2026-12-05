# Restling Server — Operational Validation

## 1. Purpose

This document defines operational validation procedures for Restling Server.

Operational validation complements automated unit, integration, and API contract tests by verifying application behaviour in a running environment.

Its objectives are to:

- Verify database and application configuration.
- Validate database migrations and schema consistency.
- Confirm application behaviour during restarts and infrastructure failures.
- Verify authentication-state persistence.
- Validate maintenance operations and scheduling.
- Confirm deployment-specific security safeguards.
- Establish repeatable operational acceptance procedures.

This document does not replace `ARCHITECTURE.md`, `TECHNICAL_REQUIREMENTS.md`, `CODING_STANDARDS.md`, or automated regression testing.

Unimplemented functionality is tracked separately in `DEFERRED_WORK.md`.

## 2. Validation principles

- Perform validation against an explicitly identified environment.
- Never perform destructive validation against production data.
- Use synthetic accounts, credentials, and test data wherever possible.
- Never record plaintext passwords, raw authentication tokens, or infrastructure secrets in validation reports.
- Prefer existing automated test evidence where it adequately demonstrates the required behaviour.
- Do not duplicate automated tests without a meaningful operational reason.
- Distinguish verified behaviour from assumptions based on source-code inspection.
- Record failures, limitations, and unresolved findings explicitly.
- Repeat affected operational checks following relevant implementation or infrastructure changes.

## 3. Validation stages

### 3.1 Local operational validation

Performed after approved implementation and remediation changes have passed automated regression tests.

The purpose is to verify that the application, PostgreSQL database, CLI, and supporting services operate correctly together.

### 3.2 Production deployment validation

Performed against the intended deployment infrastructure before accepting production traffic.

The purpose is to verify deployment-specific configuration, security, resource capacity, maintenance scheduling, backup, and recovery procedures.

Production-specific checks do not block local development unless they reveal an underlying application defect.

## 4. RS-003 — User management

**Status:** Local development smoke tests passed; remaining checks pending (see section 7.1).

### 4.1 Prerequisites

- [ ] Approved RS-003 remediation completed.
- [ ] Full automated regression suite passed.
- [ ] Ruff linting and formatting checks passed.
- [ ] Strict Pyright checks passed.
- [ ] Dependency lockfile validation passed.
- [ ] Dedicated local validation database available.
- [ ] Server configuration reviewed.
- [ ] Synthetic administrator and ordinary user accounts available.

Run the standard quality checks:

```bash
make check
```

### 4.2 Database migrations and schema consistency

- [ ] Verify that Alembic reports the expected migration head.
- [ ] Verify that the validation database is at the current migration head.
- [ ] Verify consistency between ORM metadata and the migrated database schema.
- [ ] Verify that migrations can be applied successfully to a fresh database.
- [ ] Verify expected tables, constraints, foreign keys, and indexes.
- [ ] Verify that application startup does not automatically execute migrations.

Relevant commands:

```bash
uv run alembic heads
uv run alembic current
uv run alembic check
```

Apply migrations explicitly against the intended database when required:

```bash
uv run alembic upgrade head
```

Use a disposable database for fresh-install migration validation.

### 4.3 Application startup and shutdown

- [ ] Start the application using valid configuration.
- [ ] Verify successful application startup.
- [ ] Verify that `/health` returns HTTP 200.
- [ ] Verify that `/ready` returns HTTP 200 when PostgreSQL is available.
- [ ] Verify graceful application shutdown.
- [ ] Verify successful application restart.
- [ ] Verify that invalid required configuration prevents successful startup.
- [ ] Verify that configuration validation errors do not expose sensitive input values.

**Related findings:** F-11, F-12.

### 4.4 Authentication persistence across application restarts

- [ ] Authenticate a synthetic user and obtain valid credentials.
- [ ] Verify access to an authenticated endpoint.
- [ ] Restart Restling Server without modifying its database.
- [ ] Verify that the unexpired access credential remains valid.
- [ ] Verify that the unexpired refresh credential remains usable.
- [ ] Verify that refresh-token rotation continues to operate correctly.
- [ ] Verify that revoked credentials remain invalid following a restart.
- [ ] Verify that consumed one-time credentials remain unusable following a restart.
- [ ] Verify that active-session limits remain enforced following a restart.

Application restarts must not reset authentication state or bypass credential expiration and revocation policies.

### 4.5 Database outage and recovery

Perform these checks only against a disposable or dedicated validation environment.

- [ ] Start Restling Server with PostgreSQL available.
- [ ] Verify successful health and readiness responses.
- [ ] Temporarily interrupt PostgreSQL availability.
- [ ] Verify that `/health` continues to report process liveness while the application remains running.
- [ ] Verify that `/ready` returns HTTP 503.
- [ ] Verify that readiness failure responses complete within the intended deployment-level probe deadline.
- [ ] Verify the configured connection-establishment, pool-acquisition and readiness statement timeouts (defaults: 3, 3 and 2 seconds respectively).
- [ ] Verify that both readiness outcomes return `Cache-Control: no-store`.
- [ ] Verify that readiness probes do not change the timeout of subsequent application queries.
- [ ] Verify that readiness responses do not expose database credentials or internal exception details.
- [ ] Restore PostgreSQL availability.
- [ ] Verify that `/ready` returns HTTP 200 again.
- [ ] Verify that authenticated application operations recover successfully.
- [ ] Verify that existing persisted authentication state remains consistent.

The configured timeouts cover distinct operations, not the whole HTTP request.
DNS, network stalls, pool pre-ping and transaction setup/cleanup may extend the
response time. Configure an external HTTP probe deadline and an appropriate
monitoring frequency. A successful readiness probe does not replace migration
and schema validation.

**Related finding:** F-12.

### 4.6 Authentication maintenance

Execute:

```bash
uv run restling-admin cleanup-auth
```

- [ ] Verify successful execution of all seven cleanup operations.
- [ ] Verify that expired and obsolete records beyond their retention periods are removed.
- [ ] Verify that active authentication records are preserved.
- [ ] Verify that historical records within their retention periods are preserved.
- [ ] Verify that historical audit records remain independent of account deletion.
- [ ] Repeat the command and verify safe, repeatable behaviour.
- [ ] Verify that overlapping maintenance executions are rejected.
- [ ] Verify that delayed cleanup does not extend credential validity.

Existing automated tests may provide evidence for individual retention boundaries, rollback, batching, and concurrency behaviour.

### 4.7 SMTP-enabled operation

- [ ] Verify SMTP configuration using a controlled mail server.
- [ ] Verify administrator-issued account invitations.
- [ ] Verify account activation using the delivered credential.
- [ ] Verify self-service password recovery.
- [ ] Verify email-change verification.
- [ ] Verify notification to the previous email address after a successful email change.
- [ ] Verify safe handling of SMTP delivery failures.
- [ ] Verify that SMTP delivery failures do not expose credentials or sensitive message contents.

Local SMTP validation may use Mailpit or an equivalent controlled mail-testing service.

### 4.8 SMTP-free operation

- [ ] Start Restling Server without SMTP configuration.
- [ ] Verify administrator-issued manual invitations.
- [ ] Verify account activation using a manually delivered credential.
- [ ] Verify administrator-assisted password recovery.
- [ ] Verify that public email-based recovery reports unavailability correctly.
- [ ] Verify that email-dependent operations fail safely.
- [ ] Verify that unavailable SMTP does not prevent unrelated application operations.

### 4.9 Sensitive information protection

Use synthetic secrets when deliberately triggering failures.

- [ ] Verify that configuration validation errors redact sensitive input.
- [ ] Verify that SQLAlchemy statement logs and rendered statement exceptions hide bound parameters, using synthetic values and a failure that does not echo them in the native driver error.
- [ ] Verify that raw exception attributes, SQL literals, query results and captured local variables are not exposed by diagnostic systems.
- [ ] Verify that PostgreSQL server-side logging is configured to avoid sensitive data disclosure.
- [ ] Verify that PostgreSQL driver errors are handled without unnecessarily exposing sensitive account data.
- [ ] Verify that HTTP error responses do not expose internal exceptions or tracebacks.
- [ ] Verify that passwords, password hashes, authentication tokens, and token hashes are not inadvertently logged.
- [ ] Verify that manual activation and recovery credentials are displayed only through their intended authorized workflows.

**Related findings:** F-11, F-14.

## 5. Production deployment validation

**Status:** Pending deployment-specific verification

Complete these checks before accepting production traffic.

### 5.1 Secure transport and trusted proxies

- [ ] Verify HTTPS for externally exposed application endpoints.
- [ ] Verify trusted public application URL configuration.
- [ ] Verify explicit trusted reverse-proxy configuration.
- [ ] Verify that incoming forwarding headers are sanitized.
- [ ] Verify that untrusted clients cannot bypass the reverse proxy.
- [ ] Verify production SMTP encryption and certificate verification where SMTP is enabled.
- [ ] Verify gateway-level authentication and credential-recovery abuse protection.
- [ ] Verify appropriate request-size limits and request timeouts.

Application-level login rate limiting remains tracked under DW-001. Its deferral does not remove the requirement for production gateway-level abuse protection.

### 5.2 Database connection capacity

- [ ] Establish expected application worker count.
- [ ] Establish PostgreSQL connection capacity.
- [ ] Review connection pool size and overflow limits.
- [ ] Account for CLI, maintenance, migration, monitoring, and other database connections.
- [ ] Verify appropriate connection establishment and pool acquisition timeouts.
- [ ] Verify appropriate database query timeouts where required.
- [ ] Verify that ordinary database interruptions can be recovered from safely.

Connection pool sizing must be based on actual deployment requirements rather than speculative performance optimization.

### 5.3 Maintenance scheduling

- [ ] Configure hourly execution of `restling-admin cleanup-auth` through an external scheduler.
- [ ] Verify execution under a trusted operating-system account.
- [ ] Verify access to the intended database and runtime configuration.
- [ ] Observe at least one successful scheduled execution.
- [ ] Verify that maintenance failures are detectable by operators.
- [ ] Verify that scheduler configuration and logs do not expose secrets.
- [ ] Verify that maintenance scheduling remains independent of API worker restarts.

### 5.4 Database backup and recovery

- [ ] Establish an appropriate database backup policy.
- [ ] Verify secure storage and access restrictions for backups.
- [ ] Verify successful restoration into an isolated environment.
- [ ] Verify restored database schema consistency.
- [ ] Verify restored application functionality.
- [ ] Review authentication and credential-revocation implications when restoring older database snapshots.
- [ ] Document the operational recovery procedure.

Backup restoration must not be tested destructively against the production database.

### 5.5 Operational monitoring

- [ ] Verify application liveness and readiness monitoring.
- [ ] Verify visibility of application startup failures.
- [ ] Verify visibility of database connectivity failures.
- [ ] Verify visibility of maintenance failures.
- [ ] Monitor database connection utilization.
- [ ] Monitor authentication-related database growth.
- [ ] Verify appropriate audit-log retention configuration.
- [ ] Verify that diagnostic logging does not expose sensitive information.

No particular monitoring platform is prescribed.

## 6. Frontend integration security validation

Complete these checks when implementing credential-related frontend workflows. Record complementary end-to-end client behaviour and evidence in [`CLIENT_INTEGRATION_TESTING.md`](CLIENT_INTEGRATION_TESTING.md); the integration checklist does not replace these security checks.

- [ ] Verify that activation, password-reset, and email-verification pages do not consume credentials through GET requests.
- [ ] Verify an appropriate `Referrer-Policy` on credential-bearing pages.
- [ ] Remove sensitive credentials from visible URLs after extraction where appropriate.
- [ ] Prevent credential disclosure through analytics and third-party scripts.
- [ ] Prevent sensitive response caching.
- [ ] Verify that proxy and application logs do not retain raw credential-bearing URLs.
- [ ] Verify safe client-side storage and handling of authentication credentials.
- [ ] Verify frontend behaviour when credentials expire or sessions are revoked.

## 7. Validation records

Record operational validation results for each reviewed milestone or deployment.

| Field | Value |
| --- | --- |
| Milestone | |
| Repository revision | |
| Validation date | |
| Environment | |
| PostgreSQL version | |
| Alembic revision | |
| Application configuration profile | |
| Validation outcome | |
| Outstanding findings | |
| Operational limitations | |

Allowed validation outcomes:

- **Passed:** Expected behaviour verified.
- **Failed:** Expected behaviour not satisfied.
- **Pending:** Verification has not yet been performed.
- **Not applicable:** Check does not apply to the evaluated environment, with justification.

### 7.1 RS-003 development acceptance evidence — A-04

| Field | Value |
| --- | --- |
| Milestone | RS-003 security and acceptance remediation |
| Repository revision | `eb007258c9470846429bc4914a2c3a3d47b57d89` |
| Validation date | 2026-12-05 |
| Environment | Local development; Uvicorn on loopback; dedicated PostgreSQL Docker container; Mailpit |
| PostgreSQL version | 17 (container image major version) |
| Alembic revision | `644f70ac58ad` |
| Application configuration profile | Local development, SMTP enabled |
| Validation outcome | Passed — six scoped smoke tests and SMTP password recovery |
| Outstanding findings | No confirmed blocking defect in the exercised scenarios |
| Operational limitations | See below |

The following evidence was observed in the developer's local terminal output.
The automated regression baseline is 1,331 passing tests at the same revision
(GitHub Actions run 47534808248).

| ID | Scenario | Observed evidence | Outcome |
| --- | --- | --- | --- |
| ST-01 | Existing database migrations and schema | Alembic current and heads both `644f70ac58ad`; `alembic check` reported no new upgrade operations | Passed |
| ST-02 | Startup, shutdown and restart | Startup and graceful shutdown completed; health and readiness returned HTTP 200 before and after restart; readiness `no-store` | Passed |
| ST-03 | Authentication persistence | Profile HTTP 200 before and after restart; refresh succeeded, retained session ID and rotated token; new access token returned HTTP 200 | Passed |
| ST-04 | PostgreSQL interruption and recovery | Container confirmed stopped; health HTTP 200; readiness HTTP 503 with `DATABASE_UNAVAILABLE`, generic message and `no-store` (1.628 ms observed); after container restart readiness and profile HTTP 200 without application restart | Passed |
| ST-05 | Authentication maintenance | All seven cleanup counts reported on two executions, all zero; active session remained usable (profile HTTP 200) | Passed |
| ST-06 | Configuration diagnostics | Invalid credential-bearing public URL rejected; startup exit 3 and CLI exit 2; sanitized error and no synthetic secret in captured logs | Passed |
| Additional | SMTP password recovery | Mailpit delivered reset link; reset HTTP 200 with `no-store`; subsequent login and profile access succeeded | Passed |

The initial authentication attempt did not establish a valid session; after
password recovery, the successful login provided the baseline for ST-03. The
initial outage attempt did not establish database unavailability; ST-04 was
repeated with the stopped container explicitly confirmed. Neither initial
attempt is counted as passing evidence.

**Development acceptance disposition:** Accept the scoped local smoke-test
results and reuse the verified regression evidence for detailed retention,
concurrency, revocation and SQLAlchemy bound-parameter protection. Approval
of this acceptance record accepts the following outstanding checks for later
verification; it does not mark them as passed or waive their requirements:

- Fresh-install migrations on a disposable database and additional schema
  and startup-migration checks not exercised by ST-01.
- Remaining restart persistence cases (revocation, consumed one-time tokens,
  session limits), detailed retention boundaries and overlapping maintenance.
- Network stalls, pool saturation, readiness timeout isolation and
  deployment-level probe deadlines beyond the controlled container shutdown.
- Remaining SMTP-enabled workflows and SMTP-free operation.
- Deployment-specific diagnostic configuration, secure transport, gateway
  abuse protection, scheduling, monitoring, backup and recovery.
- Comprehensive Postman API validation and frontend integration, including
  CIT-001 and section 6 security checks.

No raw credentials or personal account identifiers are retained in this record.
The section 4 checklists remain available for individual verification; this
record is not a claim that every checkbox has passed. Production validation
remains pending and must be completed before accepting production traffic.

## 8. Completion criteria

Local operational validation is complete when all applicable local checks have passed or outstanding findings have been explicitly reviewed and accepted.

Production operational validation is complete when all applicable deployment-specific checks have passed and required operational safeguards are in place.

A successful automated test suite or static source-code review alone does not constitute completed operational validation.
