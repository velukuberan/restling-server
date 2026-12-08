# Deferred Work

This document tracks explicitly deferred requirements and improvements identified during implementation and acceptance reviews.

Deferred items are not abandoned requirements. Each item records its original scope, reason for deferral, current safeguards, implementation prerequisites, and acceptance requirements.

Deferred work must be distinguished from mandatory remediation required before completing the current development milestone.

## DW-001 — Application-level login rate limiting

**Status:** Deferred

**Origin:** RS-003 final acceptance review

**Finding:** F-01

**Related acceptance criteria:** AC-20, AC-21, AC-22

### Background

The original RS-003 design specified PostgreSQL-backed application-level login failure counters and temporary restrictions.

The current implementation delegates general authentication request rate limiting to a trusted reverse proxy or API gateway.

Application-level password-recovery and email-change rate limiting are already implemented and remain unaffected by this deferral.

### Reason for deferral

Application-level login rate limiting requires additional persistence, configuration, concurrency safeguards, security-policy implementation, and automated test coverage.

This work is deferred to a dedicated security milestone to allow completion of the current acceptance review, mandatory remediation, Postman API validation, and frontend integration.

### Current safeguards

- Production deployments must enforce authentication request rate limiting at a trusted reverse proxy or API gateway.
- Authentication and account-eligibility checks remain enforced by the application.
- Passwords are protected using Argon2id hashing.
- Existing password-recovery and email-change abuse-prevention mechanisms remain active.
- Trusted client IP resolution and normalization are already implemented.

### Known limitations

- The application does not maintain failed-login counters.
- The application does not independently enforce temporary login restrictions.
- Login request-abuse protection depends on deployment configuration.
- Reverse-proxy rate limiting does not necessarily distinguish successful authentication from failed password attempts.

### Future implementation requirements

| Requirement | Default |
| --- | --- |
| Email and source-IP failure threshold | 5 |
| IP-wide failure threshold | 30 |
| Failure observation window | 15 minutes |
| Temporary restriction duration | 15 minutes |
| Persistence backend | PostgreSQL |

The implementation must:

- Maintain atomic, shared failure counters across application workers.
- Use fixed observation windows and temporary restrictions.
- Prevent blocked requests from extending existing restrictions.
- Clear applicable failure counters following successful eligible authentication.
- Prevent account enumeration through rate-limiting behaviour.
- Avoid purely email-global account lockouts.
- Use trusted, normalized client IP addresses.
- Protect stored rate-limit identifiers using purpose-specific HMAC digests.
- Support controlled HMAC key rotation without invalidating passwords or sessions.
- Return HTTP 429 with the `TOO_MANY_LOGIN_ATTEMPTS` error code and a `Retry-After` header during an applicable restriction.
- Record appropriate authentication-security audit events.
- Integrate obsolete rate-limit counter cleanup with the existing authentication maintenance mechanism.
- Preserve existing authentication contracts and architectural boundaries.

### Architectural constraints

- PostgreSQL remains the initial persistence backend.
- Application-level protection supplements rather than replaces reverse-proxy protection.
- Rate-limit persistence should remain behind a focused application-facing boundary.
- A future Redis implementation may be considered when justified by operational requirements.
- Do not introduce Redis, speculative provider systems, or unnecessary abstractions as part of the initial implementation.

### Implementation prerequisites

Resume this item after completing:

- RS-003 final acceptance review.
- Approved RS-003 remediation.
- Postman API validation.
- Frontend integration and end-to-end validation.

### Completion criteria

Re-evaluate AC-20, AC-21, and AC-22 against the original RS-003 requirements.

Complete appropriate unit, PostgreSQL integration, API, concurrency, and deployment validation before marking this item as completed.

### Password-recovery identifier privacy (A01-02)

**Severity:** Low — defence in depth.

The password-recovery rate-limit email key currently uses an unkeyed SHA-256
digest of the normalized email address. It avoids storing the raw address in
the key, but predictable email addresses may be matched against known or
guessed addresses if rate-limit records are exposed.

Evaluate a purpose-specific keyed digest for password-recovery identifiers as
part of DW-001's identifier-protection and key-rotation design. This is a privacy
improvement, not a confirmed violation of the existing recovery contract.
Existing recovery throttling and retention must remain active.

Affected paths: `src/restling_server/users/service.py`, `users/models.py`,
`core/config.py` (under `src/restling_server/`), applicable Alembic migrations
and password-recovery tests.

Before implementation, define migration or expiry of existing counters and
rotation semantics so that a key change cannot silently bypass active limits.
Verify purpose separation, shared-worker consistency, absence of raw identifiers
in stored keys, safe rotation and preservation of existing recovery responses
and abuse-prevention behaviour. No new secret configuration is introduced by
this documentation update.

## DW-002 — Administrator audit-log retrieval API

**Status:** Deferred

**Origin:** RS-003 final acceptance review

**Finding:** F-10

**Related acceptance criterion:** AC-23

### Background

Security audit records are persisted in PostgreSQL independently of account existence. However, the administrator-facing REST API for retrieving these records has not been implemented.

### Reason for deferral

Audit-log retrieval is a separate administrative capability and is not required for the existing authentication, account management, or session management workflows.

Security-event recording and retention remain mandatory and are not included in this deferral.

### Future implementation requirements

- Implement `GET /api/v1/audit-logs`.
- Restrict access to authorized system administrators.
- Support paginated retrieval.
- Preserve historical actor and target UUIDs.
- Prevent exposure of credentials and sensitive metadata.
- Provide read-only access.
- Do not expose audit-log modification or selective deletion endpoints.
- Preserve the existing configurable audit retention policy.

### Implementation prerequisites

Resume this item during a subsequent administrative feature milestone, after RS-003 remediation, Postman API validation, and initial frontend integration.

### Completion criteria

Verify administrator authorization, pagination, historical identity preservation, response safety, and read-only access through appropriate automated and integration tests.

## DW-003 — Users service decomposition and cohesion

**Status:** Deferred

**Origin:** RS-003 architecture and code quality review

**Findings:** F-15, F-16, F-17; A01-01

### Background

The users feature has grown substantially during RS-003 implementation.

The existing `users/service.py` contains multiple application responsibilities, including:

- Administrator bootstrap.
- Account creation and lifecycle management.
- Invitation management.
- Account activation.
- Password management and recovery.
- Email-address management.
- Authentication and token rotation.
- Session management and recovery.
- User profile management.
- Authentication-data maintenance.
- Security-event auditing.

The concern is not the number of lines in the file, but the concentration of multiple independently evolving responsibilities within a single module.

### Reason for deferral

Structural refactoring is intentionally deferred until the existing functionality has been validated through automated regression tests, Postman API validation, and frontend integration.

Combining structural refactoring with outstanding security remediation would increase review complexity and make regression investigation more difficult.

### Objectives

- Improve functional cohesion within the users feature.
- Establish clear internal responsibility boundaries.
- Reduce unnecessary coupling between application operations.
- Improve maintainability, extensibility, and discoverability.
- Consolidate repeated implementation patterns where meaningful.
- Prepare the users feature for future collaboration with other application features.

### Architectural constraints

- Preserve the feature-oriented modular monolith.
- Preserve the existing users feature ownership.
- Preserve public REST API contracts.
- Preserve existing security policies and authorization boundaries.
- Preserve application-owned transaction boundaries.
- Preserve database locking order and concurrency guarantees.
- Retain synchronous SQLAlchemy.
- Do not introduce speculative interfaces, generic repositories, or unnecessary architectural layers.
- Do not split modules solely to satisfy arbitrary file-size or line-count limits.
- Do not restructure production code solely to accommodate testing tools.

### Implementation approach

Before refactoring:

1. Identify cohesive application responsibilities and their dependencies.
2. Propose the smallest compatible internal module structure.
3. Review shared operations and potential circular dependencies.
4. Identify transaction and concurrency invariants that must remain unchanged.
5. Refactor incrementally, validating behaviour after each meaningful change.

The final module structure must be determined through a focused architectural review rather than prescribed prematurely.

### Implementation prerequisites

- Complete RS-003 acceptance reviews.
- Complete approved remediation.
- Pass the full automated regression suite.
- Complete Postman API validation.
- Complete initial frontend integration and end-to-end validation.

### Completion criteria

- Application responsibilities are organized into cohesive modules.
- Existing REST API and CLI contracts remain compatible.
- Existing security and concurrency guarantees remain intact.
- All automated regression tests and quality checks pass.
- Postman and frontend workflows remain functional.
- Relevant architecture documentation and architectural decision records reflect the resulting design.

### Affected repository paths

- `src/restling_server/users/service.py`
- Dependent users-feature modules.
- Relevant HTTP and CLI adapters.
- Associated automated tests.

### Application module organization

Follow the architectural decision recorded in DEC-002 of `ARCHITECTURE_DECISION_RECORD.md`.

The refactoring must organize the existing application service layer into cohesive, responsibility-oriented modules.

Existing application modules, including `invitations.py`, `password_recovery.py`, and `email_change.py`, should be evaluated as natural locations for related application responsibilities.

Do not introduce an additional orchestration layer between external adapters and application services.

The objective is to improve cohesion and correct responsibility boundaries within the existing architecture, not to increase the number of architectural layers.

The final module organization must be reviewed and agreed upon before implementation.


### CLI adapter responsibility refinement (F-17)

The CLI is an external application adapter and must follow the same responsibility boundaries as the HTTP adapter.

The current CLI implementation contains feature-specific ORM queries, administrator authentication and eligibility decisions, pending-account lookup logic, transaction coordination, and authentication-maintenance workflow orchestration.

These responsibilities must be relocated to appropriate application operations within the users feature.

The CLI must remain responsible for argument parsing, interactive input, infrastructure initialization, application operation invocation, safe terminal output, and exit-status handling.

The CLI must not directly execute feature-specific ORM queries or independently implement business rules and authorization policies.

Infrastructure initialization at the CLI composition boundary remains permitted.

Existing CLI commands, arguments, output contracts, authorization policies, transaction boundaries, advisory locks, and concurrency guarantees must be preserved.

This refinement must be implemented alongside F-15 and F-16 without introducing an additional architectural layer.

### HTTP adapter authorization and transaction ownership (A01-01)

**Severity:** Medium — architectural and concurrency concern.

Some HTTP operations, including account creation, suspension and restoration,
authenticate the caller in an adapter transaction before invoking a separate
application operation. Application operations also enforce relevant eligibility
checks, but this split can complicate reasoning about concurrent credential
invalidation. No exploitable authorization bypass was established by A-01.

This observation extends the existing F-16 HTTP adapter refinement; it is not a
new architectural layer or an independent refactoring milestone. Review the
corresponding CLI boundaries together with F-17.

Affected paths: `src/restling_server/users/routes.py`, `users/service.py`,
`users/cli.py` (under `src/restling_server/`), `ARCHITECTURE.md` and associated
API/database concurrency tests.

Keep existing authorization checks active. Before refactoring, verify whether
in-flight privileged operations can proceed after credential revocation,
expiration or loss of administrator eligibility. If a release-blocking bypass
is established, reassess the deferral promptly. Align application-owned
transactions, lock acquisition and authorization revalidation with the existing
stronger account-deletion pattern where appropriate. Preserve API and CLI
contracts, audit semantics and established lock ordering. Add targeted
concurrency regression coverage for the applicable invalidation scenarios.

## DW-004 — Invitation delivery reliability and retry semantics

**Status:** Deferred

**Origin:** RS-003 cumulative architecture and security review (A-01)

**Finding:** A01-03

**Severity:** Low — workflow reliability.

**Related acceptance criterion:** AC-27

### Background

The SMTP invitation operation commits issuance or replacement of the activation
credential before submitting the message. If delivery fails, the account remains
pending, but the previous invitation may already be invalidated and the newly
issued credential may not have reached its recipient. The pending-account
email-correction workflow uses a different delivery/finalization sequence.
SMTP and PostgreSQL cannot participate in a single atomic transaction.

### Reason for deferral

Existing replacement invitations provide a recovery path. No release-blocking
security defect was established. Observe actual administrator retry behaviour
through Postman and frontend integration before selecting a design change.

### Current safeguards

- Preserve the pending account on delivery failure and report the failure.
- Replacement invitations invalidate previous usable activation credentials.
- Do not retain raw activation credentials in the database or expose them
  outside authorized delivery workflows.
- Keep SMTP communication outside an active database transaction.

### Future implementation requirements

Evaluate retry behaviour, ambiguous delivery outcomes, concurrent replacements
and the effect of failed delivery on prior invitations. Document the selected
credential lifecycle and client-visible failure/retry contract. Prefer the
smallest compatible change; do not introduce an outbox, message broker or
background worker without concrete requirements and architectural review.

### Affected repository paths

- `src/restling_server/users/invitations.py`
- `src/restling_server/users/service.py`
- `src/restling_server/users/routes.py`
- Associated invitation, account lifecycle and API integration tests.

### Implementation prerequisites

Complete applicable Postman and frontend invitation tests, including SMTP
failure and administrator retry. Review actual failure evidence before
selecting a solution.

### Completion criteria

Verify failed and ambiguous SMTP outcomes, successful retry, concurrent
replacement, pending-account preservation, credential expiration and
invalidation, and safe error responses. Ensure at most one usable activation
credential remains and no unintended credential disclosure occurs. Preserve
existing account and transaction invariants and document the resulting API
and client behaviour.

## DW-005 — Structured field-level validation errors

**Status:** Deferred

**Origin:** RS-003 Postman API acceptance testing

### Background

The current REST API returns a consistent error envelope containing a stable error code and a human-readable message.

Input-validation failures currently return a generic `VALIDATION_ERROR` response without identifying individual invalid fields or reporting multiple validation failures.

The existing implementation correctly rejects invalid input. This deferred item represents an improvement to the client integration and developer experience, not a defect in the current validation behaviour.

### Reason for deferral

Structured field-level validation errors require a consistent application-wide API contract.

Introducing endpoint-specific validation response structures during RS-003 would increase inconsistency and unnecessary implementation complexity.

The existing validation behaviour is sufficient for completing the current acceptance milestone.

### Current safeguards

- Server-side validation remains mandatory and authoritative.
- Invalid input must continue to be rejected.
- Existing HTTP status codes and error envelopes remain unchanged.
- Clients should communicate known field requirements and provide immediate client-side validation feedback.
- Client-side validation must not replace server-side validation.

### Future implementation requirements

- Extend the existing error envelope to support structured validation details.
- Return multiple detected field-level validation errors in a single response where applicable.
- Provide field identifiers, stable validation error codes, and human-readable messages.
- Support required-field, format, minimum-length, maximum-length, unsupported-value, and forbidden-field validation failures.
- Establish consistent field-identification semantics, including nested request structures where applicable.
- Allow Restling Desktop and third-party clients to associate validation errors with individual input fields.
- Preserve generic authentication and security-sensitive error responses where additional details could disclose protected information.
- Prevent disclosure of submitted passwords, tokens, credentials, internal exceptions, and other sensitive information.

### Architectural constraints

- Preserve the existing REST API error envelope.
- Maintain compatibility with existing clients.
- Establish an application-wide validation contract rather than independent feature-specific formats.
- Preserve existing modular architecture and responsibility boundaries.
- Do not introduce unnecessary abstraction layers or duplicate validation rules within the server.
- Do not expose raw framework-generated validation errors without appropriate sanitization.

### Implementation prerequisites

- Complete RS-003 Postman API validation.
- Review validation requirements during initial frontend integration.
- Define and approve the structured validation-error contract before implementation.
- Evaluate the existing request-validation and error-handling mechanisms.

### Completion criteria

- Multiple invalid fields can be reported in a single response.
- Field identifiers and validation error codes are consistent across applicable endpoints.
- Existing HTTP status codes and error-envelope compatibility are preserved.
- Clients can associate returned errors with individual form fields.
- Security-sensitive error responses remain appropriately generic.
- No sensitive submitted values or internal implementation details are disclosed.
- Relevant API documentation, automated tests, Postman tests, and frontend integration tests are updated.
