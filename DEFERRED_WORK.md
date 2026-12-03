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
