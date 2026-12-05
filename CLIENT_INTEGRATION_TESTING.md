# Client Integration Testing

## 1. Purpose

This living document records scenarios to verify through actual client interaction
with Restling Server, using Postman and the Restling frontend. It complements
server regression tests and [operational validation](OPERATIONAL_VALIDATION.md).
Known defects and implementation improvements belong in [Deferred Work](DEFERRED_WORK.md),
subject to release-blocker classification. Do not mark a scenario as passed
without observed evidence; record the revision, client, environment, date and
outcome without retaining secrets.

## 2. Integration testing scenarios

### CIT-001 — Concurrent refresh-token coordination

**Status:** Pending

**Priority:** High

**Area:** Authentication and session management

**Responsibility:** Client integration

**Related acceptance criterion:** AC-15

#### Background

Restling Server rotates refresh tokens and detects reuse of previously consumed
refresh credentials. Reusing a consumed refresh token triggers revocation of the
associated login session under the replay-detection contract. Clients must
coordinate concurrent refresh attempts to prevent legitimate requests from
accidentally triggering replay protection.

#### Acceptance criteria

- [ ] Multiple simultaneous requests requiring refresh initiate only one refresh operation per session.
- [ ] Concurrent requests wait for the ongoing refresh operation.
- [ ] Newly issued credentials replace previous credentials consistently.
- [ ] Waiting requests resume using the newly issued access token, where retry is safe under the request contract.
- [ ] Consumed refresh tokens are not unintentionally reused.
- [ ] Failed refresh operations are handled consistently across waiting requests.
- [ ] Network interruption or an ambiguous refresh response does not cause uncontrolled retries with consumed credentials; the client can require authentication again when necessary.
- [ ] Intentional refresh-token replay triggers the expected server-side session revocation.
- [ ] Session revocation is correctly reflected in client authentication state.

#### Verification environments

- [ ] Postman — verify server-side rotation and replay behaviour with disposable accounts/sessions.
- [ ] Restling frontend — verify concurrent request coordination and authentication-state management.

#### Test evidence

| Field | Value |
| --- | --- |
| Server revision | Pending |
| Client and version | Pending |
| Environment and date | Pending |
| Observed outcome | Pending |

#### Notes

This scenario is an integration requirement, not a confirmed server defect.
It specifies observable client behaviour, not a particular frontend architecture.
Use synthetic accounts and redact all credentials from evidence. Classify any
newly discovered defects separately.
