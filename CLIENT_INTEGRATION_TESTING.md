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

### CIT-002 — Environment variable persistence and cross-request consistency

**Status:** Pending implementation and acceptance verification

**Priority:** High

**Area:** Environment management and request scripting

**Responsibility:** Restling Desktop client

**Related scenario:** CIT-001

#### Background

During RS-003 integration and acceptance testing on December 8, 2026, an environment-variable consistency problem was observed in Postman.

A successful refresh-token rotation returned new authentication credentials. All 15 post-response assertions passed, including assertions verifying that the newly issued credentials were stored in the environment.

However, subsequent requests failed authentication because the environment still contained previous credentials.

A controlled experiment using the unauthenticated health endpoint reproduced a similar inconsistency independently of authentication and database operations.

#### Observed reproduction

1. Create an environment variable with the value `value-001`.
2. Independently verify that the variable exists in the environment.
3. Update the variable to `value-002` through a post-response script.
4. Read the variable within the same script execution and verify that it equals `value-002`.
5. Inspect the environment and observe that its displayed value remains `value-001`.
6. Execute a separate read-only request that checks both the environment value and resolved variable value.
7. Observe that both assertions expecting `value-002` fail.

The original update request passed its assertions, but the updated value was not available to the subsequent verification request.

The precise cause of the Postman behaviour remains under investigation. This observation is not a confirmed Restling Server defect.

#### Engineering requirements

Successful environment-variable assignments must be reflected consistently in subsequent request executions within the applicable environment and scope.

An assignment must not require repeated request execution, manual saving, environment reselection, or application restart to become available to subsequent requests.

Same-script read-after-write consistency alone is insufficient evidence of successful persistence.

Variable scope resolution, runtime visibility and durable persistence must be independently verifiable.

#### Acceptance criteria

- [ ] New environment variables can be created through scripts.
- [ ] Existing environment variables can be updated through scripts.
- [ ] Updated values are visible immediately within the same script execution.
- [ ] Updated values are available to subsequent independent requests.
- [ ] The environment editor reflects successfully committed values.
- [ ] Variable resolution respects the documented scope and precedence rules.
- [ ] Pre-request and post-response variable assignments behave consistently.
- [ ] Repeated updates do not restore previously stored values.
- [ ] Persistent environment values survive application restarts.
- [ ] Failed persistence operations are observable and are not silently reported as successful.
- [ ] Authentication credential updates do not leave partially updated credential sets.
- [ ] Successful refresh-token rotation does not require repeated execution to make replacement credentials available.
- [ ] Concurrent variable modifications follow explicitly defined consistency and conflict-resolution rules.
- [ ] Sensitive variable values are not exposed through diagnostic output or test evidence.

#### Test evidence

| Field | Value |
| --- | --- |
| Observation date | 2026-12-08 |
| Client | Postman Desktop |
| Client version | Not yet recorded |
| Environment | Ubuntu, Local Development |
| Server | Restling Server |
| Reproduction endpoint | GET /health |
| Variable creation | Passed |
| Same-script variable update | Passed |
| Independent environment inspection | Mismatch observed |
| Cross-request verification | Failed, 0/2 assertions passed |
| Root cause | Under investigation |
| Restling Desktop verification | Pending |

#### Notes

This requirement concerns observable client behaviour and does not prescribe a particular scripting engine, storage mechanism, synchronization strategy, or implementation architecture.

The Restling Desktop implementation must define the applicable variable lifecycle, persistence boundaries, scope-resolution rules and failure-handling semantics before implementation.

Use non-sensitive synthetic values when testing variable persistence. Never retain raw authentication credentials in test evidence.

Transfer this requirement to the dedicated Restling Desktop scripting and API-testing requirements documentation when that specification is established.
