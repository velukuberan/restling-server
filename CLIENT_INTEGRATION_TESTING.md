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

However, a subsequent profile request returned HTTP 401 (1/9 assertions passed). Independent environment inspection showed that the current access and refresh tokens still matched the previous credentials rather than the newly issued credentials.

This is consistent with stale credential use, although the actual transmitted Authorization header was not independently verified.

A controlled experiment using the unauthenticated health endpoint reproduced a similar inconsistency independently of authentication and database operations.

#### Observed reproduction

1. Create an environment variable with the value `value-001`.
2. Independently verify that the variable exists in the environment.
3. Update the variable to `value-002` through a post-response script.
4. Read the variable within the same script execution and verify that it equals `value-002`.
5. Inspect the environment and observe that its displayed value remains `value-001`.
6. Execute a separate read-only request that checks both the environment value and resolved variable value.
7. Observe that both assertions fail. Both `pm.environment.get()` and `pm.variables.get()` return `value-001`.
8. Execute the original update request a second time without modifying its scripts.
9. Observe that both assertions pass again and the environment now contains `value-002`.
10. Execute the independent verification request again.
11. Observe that both assertions pass and both variable lookups return `value-002`.

The experiment establishes that successful same-script read-after-write assertions do not guarantee cross-request variable consistency.

The inconsistency was reproduced independently of authentication, refresh-token rotation, database operations, pre-request scripts and application restarts.

The precise internal cause of the Postman behaviour remains unconfirmed; further investigation is deferred. This observation is not a confirmed Restling Server defect.

A second execution resolved the inconsistency in this experiment but has not been established as a reliable workaround.

**Safety consideration:** Never repeat a refresh-token rotation request using a potentially consumed credential merely to force environment-variable persistence. This can trigger replay detection and revoke the associated session.

#### Additional investigation and operational precautions

Further controlled experiments were performed using the unauthenticated health endpoint and non-sensitive synthetic environment values.

| Experiment | Environment editor | Observed outcome |
| --- | --- | --- |
| Double assignment within one post-response script | Open | Updated value not persisted |
| Unset and recreate variable | Open | Updated value not persisted |
| Delayed script completion (1 second) | Open | Updated value not persisted |
| Pre-request variable assignment | Open | Updated value not persisted |
| Pre-request assignment after closing the editor | Closed | `value-003` persisted |
| Post-response assignment | Closed | `value-004` persisted |
| Subsequent post-response assignment | Closed | `value-005` persisted |
| Post-response assignment after reopening the editor | Open | `value-006` persisted |
| Subsequent post-response assignment | Open | `value-007` persisted |

The unsuccessful experiments reported successful assertions within their respective request executions despite the environment editor retaining the previous value.

Closing the environment editor was followed by successful updates. However, subsequent updates also succeeded with the editor open. Therefore, an open environment editor is not an established necessary or sufficient condition for reproducing the inconsistency.

Inconsistent environment editor tab navigation was also observed when opening requests from the collection.

The relationship between editor state, runtime variable state and persistent storage has not been conclusively established. The precise internal cause remains unconfirmed.

For the remaining Postman integration testing:

- Keep the environment editor closed during request execution.
- Keep the intended environment selected and active.
- Independently verify important variable updates across request executions.
- Never repeat a potentially successful refresh-token rotation solely to force variable persistence.
- Do not treat successful same-script assertions as sufficient evidence of persistence.

Closing the environment editor is an operational precaution, not a verified permanent solution.

Further investigation into Postman's internal implementation is deferred. These observations do not establish a Restling Server defect.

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
- [ ] Opening or closing the environment editor does not affect script-driven variable persistence.
- [ ] Request execution and variable persistence remain consistent regardless of editor tab navigation.
- [ ] Stale environment editor state cannot silently overwrite newer committed runtime values.
- [ ] Environment editor state remains consistent with successfully committed variable updates.
- [ ] Conflicting editor and runtime modifications are handled according to documented conflict-resolution rules.

#### Test evidence

| Field | Value |
| --- | --- |
| Observation date | 2026-12-08 |
| Client | Postman Desktop for Linux |
| Client version | 11.72.3 |
| UI version | 11.72.3-ui-251118-0501 |
| Desktop platform version | 11.71.7 |
| Architecture | x64 |
| Installation method | Snap |
| Update status | Application reported up to date |
| Environment | Ubuntu 24.04, Local Development |
| Server | Restling Server |
| Server revision | `3af529e` (last recorded local revision; not independently reverified during reproduction) |
| Reproduction endpoint | GET /health |
| Root cause | Unconfirmed; further investigation deferred |
| Restling Desktop verification | Pending |

##### Controlled experiment results

| Experiment | Assertions | Observed environment value | Outcome |
| --- | --- | --- | --- |
| Create environment variable | 2/2 | `value-001` | Passed |
| First update execution | 2/2 | `value-001` | Updated value not persisted |
| First independent verification | 0/2 | `value-001` | Failed |
| Second update execution | 2/2 | `value-002` | Updated value persisted |
| Second independent verification | 2/2 | `value-002` | Passed |

Both update executions reported successful assertions. Only the second execution resulted in the expected value becoming available to subsequent requests.

##### Independent verification failure messages

```text
Updated environment value is persisted:
AssertionError: expected 'value-001' to deeply equal 'value-002'

Resolved variable value is correct:
AssertionError: expected 'value-001' to deeply equal 'value-002'
```

Both assertions subsequently passed after the second update execution.

#### Notes

This requirement concerns observable client behaviour and does not prescribe a particular scripting engine, storage mechanism, synchronization strategy, or implementation architecture.

The Restling Desktop implementation must define the applicable variable lifecycle, persistence boundaries, scope-resolution rules and failure-handling semantics before implementation.

Use non-sensitive synthetic values when testing variable persistence. Never retain raw authentication credentials in test evidence.

Transfer this requirement to the dedicated Restling Desktop scripting and API-testing requirements documentation when that specification is established.
