# Restling Server — User and Role Management

- **Status:** Adopted subsystem design — RS-003 development acceptance; integration and deployment verification pending
- **Repository:** `velukuberan/restling-server`
- **Document path:** `docs/architecture/USER_ROLE_MANAGEMENT.md`
- **Last reviewed:** 2026-12-04

## 1. Purpose and scope

This document describes the identity, account lifecycle, authentication, membership, role, capability, and authorization design for Restling Server.

Restling Server supports centrally hosted and privately self-hosted multi-user deployments using the same application architecture, REST API contracts, and security semantics.

Restling uses **roles with capabilities**, inspired by WordPress, but does not copy WordPress's APIs, database tables, or complete permissions model. Authorization is always evaluated within the relevant scope and resource.

The RS-003 users feature establishes the server-side identity and authentication foundation. Project membership, resource-scoped authorization, collections, environments, and synchronization remain future implementation concerns.

This document defines subsystem behavior and security invariants. Detailed HTTP contracts are maintained through the implementation and generated OpenAPI specification. Physical database schemas are maintained through SQLAlchemy mappings and Alembic revisions.

### 1.1 Authority and related documents

- [`ARCHITECTURE.md`](../../ARCHITECTURE.md): overall module boundaries and dependency direction.
- [`TECHNICAL_REQUIREMENTS.md`](../../TECHNICAL_REQUIREMENTS.md): technology choices and technical constraints.
- [`CODING_STANDARDS.md`](../../CODING_STANDARDS.md): implementation, typing, tests, and quality checks.
- [`README.md`](../../README.md): installation, configuration, CLI usage, and operational guidance.
- [`ARCHITECTURE_DECISION_RECORD.md`](../../ARCHITECTURE_DECISION_RECORD.md): significant engineering decisions and their rationale.
- [`DEFERRED_WORK.md`](../../DEFERRED_WORK.md): intentionally postponed implementation and architectural refinement.
- [`OPERATIONAL_VALIDATION.md`](../../OPERATIONAL_VALIDATION.md): operational acceptance and deployment verification.
- [`CLIENT_INTEGRATION_TESTING.md`](../../CLIENT_INTEGRATION_TESTING.md): Postman and frontend integration acceptance scenarios.

If this design conflicts with the governing documents, their established precedence applies until the inconsistency is explicitly resolved and recorded.

### 1.2 Implementation status

This document distinguishes:

- **Implemented:** Functionality available in the current application.
- **Approved remediation:** Agreed requirements awaiting implementation or correction.
- **Deferred:** Intentionally postponed functionality or architectural refinement.
- **Open:** Design decisions requiring further discussion.

An established requirement does not necessarily indicate completed implementation or operational verification.

### 1.3 Restling Desktop local mode

Restling Desktop's local SQLite mode is independent of Restling Server.

Local mode may use a simpler identity or profile model and is not required to reproduce server-side account provisioning, email verification, password recovery, or session management.

Both implementations should preserve consistent resource concepts and semantics where applicable.

## 2. Design principles

1. **Authentication is not authorization.** A signed-in user cannot automatically access another user's or project's data.
2. **Roles group capabilities.** Business operations evaluate effective permissions within the applicable scope rather than scattering role-specific decisions throughout the codebase.
3. **Scope matters.** A user's system role and their role in each project are distinct.
4. **Deny by default.** Missing membership, missing capability, invalid account state, or an inaccessible resource results in denial.
5. **Ownership is explicit.** Being a project Admin does not automatically confer ownership.
6. **Server is authoritative.** Never trust client-submitted role, owner, membership, or resource-scope claims.
7. **Least privilege.** Limit access to the resources and actions needed.
8. **No speculative framework.** Start with predefined roles and straightforward authorization checks; introduce configurable roles, capability registries, or overrides only for demonstrated requirements.
9. **Decisions remain auditable.** Security-relevant account operations and privileged membership and ownership changes should be attributable to an actor where possible.
10. **Security state is persistent.** Application restarts must not reset authentication state or restore invalid credentials.
11. **Security invariants are transactional.** Related account, credential, session, and audit mutations must remain consistent under failure and concurrency.
12. **Deployment-independent behavior.** Email delivery and deployment infrastructure must not change fundamental account-management and authentication semantics.

## 3. User identity and account state

### 3.1 Account identity

A user represents one server account, identified by a stable, server-generated UUIDv7 identifier.

The account identifier is independent of the user's email address and remains unchanged when the email address or other profile information changes.

Email is the server login identifier. A separate server username is not required.

Email addresses must be normalized consistently and compared case-insensitively. Uniqueness must be enforced by the database as well as by appropriate application-level validation.

An account includes identity, profile information, system role, account status, password metadata, security restrictions, and lifecycle timestamps.

### 3.2 Account states

| Status | Meaning | Authentication eligibility |
| --- | --- | --- |
| `pending` | Account created but not activated | Not eligible |
| `active` | Account activated | Eligible, subject to security restrictions |
| `suspended` | Account administratively suspended | Not eligible |

Account status and password-reset-required state are separate concepts.

An active account may be subject to additional authentication restrictions, including a mandatory password reset.

Expiration of an invitation does not automatically delete the pending account.

Permanent deletion removes the account rather than introducing an additional account status.

### 3.3 Initial administrator provisioning

Public self-registration is outside the RS-003 scope.

The initial system administrator is created through the interactive server-side CLI:

```bash
uv run restling-admin bootstrap
```

The operation must:

- Create the initial administrator in the active state.
- Assign the `administrator` system role.
- Apply the established password policy.
- Store the password using Argon2id.
- Obtain the password through hidden interactive input.
- Never accept the password through command-line arguments.
- Prevent repeated bootstrap after initialization.
- Prevent concurrent bootstrap operations from creating multiple initial administrators.

Bootstrap does not require SMTP or email activation.

Web-based initial administrator provisioning is outside the current scope.

### 3.4 Account provisioning and invitations

Only an authorized system administrator can create server accounts and issue account invitations.

Project ownership or project administration does not grant system-account provisioning authority.

Newly provisioned ordinary accounts begin in the pending state without an administrator-assigned permanent password.

Two delivery methods are supported:

| Method | Behavior |
| --- | --- |
| SMTP invitation | Deliver an activation link to the account's email address |
| Manual invitation | Return or display an activation link through an authorized administrative workflow for secure manual delivery |

Both delivery methods use the same underlying activation mechanism.

Administrators must not generate or distribute permanent passwords for invited users.

Invitation credentials must be:

- Cryptographically random.
- Stored as digests rather than raw bearer credentials.
- Purpose-specific.
- Single-use.
- Subject to an explicit expiration timestamp.

The default invitation lifetime is 24 hours and is configurable.

Administrators may reissue invitations for pending accounts. Reissuance invalidates earlier unused activation credentials.

Concurrent reissuance must not leave multiple usable activation credentials for the same pending account.

Expired invitations may be replaced without recreating the account.

Manual possession of an activation credential does not establish independent verification of the associated email mailbox.

### 3.5 Account activation

Account activation requires a valid activation credential and a password satisfying the established password policy.

Successful activation must atomically:

1. Validate the credential and account eligibility.
2. Store the user's Argon2id password hash.
3. Transition the account from pending to active.
4. Consume the activation credential.

Invalid, expired, revoked, consumed, and wrong-purpose credentials must not activate an account.

Failure to validate the proposed password must not consume an otherwise valid activation credential.

Account activation must not automatically create a login session. The user must authenticate through the ordinary login workflow.

### 3.6 User profile management

Users may update their own permitted profile fields.

The initial editable profile fields are:

| Field | Requirement |
| --- | --- |
| `display_name` | Required display name; maximum 150 characters |
| `job_title` | Optional descriptive job title; maximum 100 characters |

The job title is profile information and does not confer authorization privileges.

System administrators may update permitted profile fields through authorized administrative operations.

Generic profile-update operations must not accept changes to:

- Account identity.
- Email address.
- System role.
- Account status.
- Password hash.
- Authentication or session state.
- Password-reset-required state.

These fields are controlled through their dedicated workflows.

### 3.7 Account suspension

Authorized system administrators may suspend eligible active accounts.

Suspension must:

- Prevent subsequent authentication.
- Immediately invalidate existing login sessions and their credentials.
- Invalidate applicable outstanding security credentials.
- Preserve the account identifier and profile.
- Preserve relevant historical security audit records.
- Enforce the authentication-eligible-administrator safeguard.

Account suspension and related security-state mutations must be atomic.

A suspended account cannot regain authentication eligibility through token refresh or possession of an old access credential.

### 3.8 Account restoration

Authorized system administrators may restore eligible suspended accounts to the active state.

Restoration does not reactivate previously revoked sessions or credentials.

Restoration supports normal restoration and security restoration. The
`require_password_reset` request flag defaults to `false`. If true, it sets the
reset-required restriction; an existing restriction is never cleared by
restoration. An active account without the restriction may authenticate with its
existing password. An account with the restriction must complete password
recovery before normal authentication is permitted.

Restoration must preserve the account's existing identifier and applicable security history.

### 3.9 Mandatory password reset

**Status:** Implemented — F-07.

An authorized system administrator may require a password reset
independently of account suspension and restoration.

The operation is exposed through:

`POST /api/v1/users/{user_id}/require-password-reset`

Active and suspended accounts are eligible for mandatory password
reset. Pending accounts must complete account activation instead.

The mandatory-reset operation must:

- Revalidate administrator authentication and authorization after
  acquiring the required concurrency locks.
- Set the password-reset-required flag.
- Preserve the account's lifecycle status and existing password hash.
- Revoke all existing non-revoked login sessions and invalidate
  their authentication credentials.
- Revoke outstanding password-reset, email-change, and
  session-recovery credentials.
- Preserve previously consumed and revoked credentials and their
  historical lifecycle information.
- Preserve unrelated accounts and their credentials.
- Enforce the authentication-eligible-administrator safeguard.
- Record the `user.password_reset_required` security audit event.
- Perform the related mutations atomically.

Login sessions revoked by this operation use the revocation reason
`password_reset_required`.

An administrator may require their own password reset only when
another authentication-eligible system administrator remains.

The operation is idempotent. Repeated authorized requests against
an account already requiring password reset must not repeat
credential invalidation, revoke newly issued recovery credentials,
or create duplicate successful enforcement audit events.

Successful enforcement, including an authorized idempotent request,
returns HTTP `204 No Content`.

The operation does not issue a password-reset credential and does
not depend on SMTP or public application URL configuration.

An active account subject to mandatory password reset must not
receive ordinary login credentials or session-recovery credentials
until password recovery has been completed successfully.

After successful password verification and active-account
validation, login returns HTTP `403 Forbidden` with the error code
`PASSWORD_RESET_REQUIRED`.

Incorrect passwords, unknown accounts, pending accounts, and
suspended accounts continue to receive the generic authentication
failure response.

The administrator-assisted password-reset-link issuance workflow
remains distinct from imposing a mandatory password reset.

Issuing a reset link alone must not implicitly impose the
mandatory-reset restriction or revoke otherwise valid sessions.

Successful password recovery clears the password-reset-required
flag without changing the account's lifecycle status or
reactivating previously revoked sessions and credentials.

### 3.10 Authentication-eligible-administrator safeguard

The server must preserve at least one authentication-eligible
system administrator.

An authentication-eligible administrator is an account that:

- Has the `administrator` system role.
- Has the `active` account status.
- Does not require a mandatory password reset.

Operations that would remove the last authentication-eligible
administrator through suspension, permanent deletion, mandatory
password-reset enforcement, or future role demotion must be
rejected.

The safeguard applies to administrative self-actions as well as
actions against other administrators.

Concurrent administrative lifecycle operations must not
collectively bypass the safeguard.

Suspension, permanent deletion, and mandatory password-reset
enforcement use a shared account-lifecycle locking mechanism
and administrator eligibility safeguard.

An administrator who is already suspended or subject to mandatory
password reset does not count toward the minimum required number
of authentication-eligible administrators.

A mandatory password-reset request rejected by this safeguard
returns HTTP `409 Conflict` with the error code
`LAST_ADMINISTRATOR`.

The rejected operation records a
`user.password_reset_required.denied` audit event with the reason
`last_administrator` after the rejected mutation transaction
has been rolled back.

Suspension, permanent deletion, and mandatory password-reset
safeguards are implemented. Future system-role demotion operations
must enforce the same invariant before being introduced.

General administrator provisioning, promotion, and demotion
workflows remain outside the currently implemented scope unless
explicitly supported by an existing authorized operation.

### 3.11 Permanent account deletion

Permanent account deletion is an authorized system-administrator operation.

An ordinary user cannot permanently delete their own account or another account.

Pending, active, and suspended accounts may be deleted, subject to applicable safeguards.

Suspension is not a prerequisite for deletion.

An administrator may delete their own account only when the authentication-eligible-administrator invariant and other applicable deletion requirements remain satisfied.

The deletion operation must:

- Revalidate authorization after acquiring relevant concurrency locks.
- Prevent concurrent authentication or lifecycle operations from leaving inconsistent account state.
- Atomically delete the account and its dependent authentication records.
- Preserve historical security audit records.
- Preserve independent abuse-prevention records according to their retention policies.
- Record the successful deletion audit event within the deletion transaction.

The current deletion implementation covers the users feature and its dependent records.

A previously deleted email address may be used to create a new account. The new account receives a different UUIDv7 identifier and does not inherit the deleted account's credentials, sessions, or historical identity.

### 3.12 Account deletion and future resource ownership

When projects, collections, environments, or other resource-owning features are introduced, account deletion must be extended to enforce their ownership, retention, and referential-integrity requirements.

An account must not be permanently deleted until all implemented resource-owning features have confirmed that deletion is permitted.

Unresolved resource ownership must prevent deletion rather than silently removing independently owned resources.

Cross-feature deletion checks must use explicit application-level operations exposed by the responsible feature.

The users feature must not directly access another feature's private persistence implementation.

Resource ownership transfer, retention, and deletion behavior remain responsibilities of the relevant resource-owning feature.

Do not introduce speculative deletion registries, event buses, provider interfaces, or dependencies on unimplemented features.

## 4. Two authorization scopes

### 4.1 System-level roles

System roles govern server-wide administration, **not** automatic access to private project data.

| System role | Responsibility |
| --- | --- |
| `administrator` | Server-wide account and operational administration, subject to authorized operations and safeguards |
| `user` | Ordinary authenticated account; may own or join projects when those capabilities are implemented |

The current users feature implements predefined system-role authorization checks.

System administrators may perform implemented and authorized operations relating to:

- Account provisioning and invitations.
- Account listing and profile administration.
- Account suspension and restoration.
- Administrator-assisted password recovery.
- Administrative email-address management.
- User-session inspection and revocation.
- Permanent account deletion.

These privileges do not automatically authorize access to private project resources, personal collections, or environment secrets.

Administrative access to security audit history through a dedicated API remains deferred under DW-002.

Operational break-glass access requires separate design and audit controls before implementation.

### 4.2 Project-level roles

**Status:** Future implementation.

Project roles are assigned **through project membership**. The same user can be Owner in Project A and Viewer in Project B.

Initial project roles:

| Role | Meaning |
| --- | --- |
| `owner` | Ultimate project control, including deletion and ownership transfer |
| `admin` | Full day-to-day project administration without ownership-level actions |
| `editor` | Create and update authorized project resources |
| `viewer` | Read authorized, non-secret project resources |

The initial project implementation will use predefined roles.

Custom role creation and per-user capability overrides remain outside the initial scope.

## 5. Roles, capabilities, and resource scope

**Status:** Future resource-authorization design baseline.

A capability is a named action such as `collections.update`. A role grants a set of capabilities; the requested resource and its scope determine whether those capabilities apply.

An allow decision requires all relevant conditions:

1. The user is authenticated and eligible to act.
2. The requested resource exists and is within a scope the user may access.
3. The user's system or project context grants the required capability.
4. Resource-specific constraints, ownership rules, and secret-handling rules permit the action.

Conceptual example, not an API or interface requirement:

```python
if can(user, "collections.update", collection):
    update_collection()
```

Prefer capability names of the form `resource.action`, for example:

- `projects.view`, `projects.update`, `projects.delete`, `projects.transfer_ownership`
- `collections.view`, `collections.create`, `collections.update`, `collections.delete`
- `environments.view`, `environments.create`, `environments.update`, `environments.delete`
- `members.invite`, `members.remove`, `members.manage_roles`

These are candidate names, not a frozen permission registry or public API.

The current system-role authorization implementation does not require a generalized capability registry.

Introduce shared capability mechanisms only when concrete resource-authorization requirements justify them.

## 6. Initial project permission matrix

**Status:** Future design baseline; not implemented.

The matrix below does not grant access to secret values simply because an actor may view an environment definition.

| Action | Owner | Admin | Editor | Viewer |
| --- | :---: | :---: | :---: | :---: |
| View project and permitted resources | Yes | Yes | Yes | Yes |
| Update project settings | Yes | Yes | No | No |
| Create or edit project collections | Yes | Yes | Yes | No |
| Delete project collections | Yes | Yes | Proposed | No |
| Manage project environment definitions | Yes | Yes | Yes | No |
| Invite members | Yes | Yes | No | No |
| Remove non-owner members | Yes | Yes | No | No |
| Change non-owner member roles | Yes | Yes* | No | No |
| Delete project | Yes | No | No | No |
| Transfer project ownership | Yes | No | No | No |
| Remove or demote an owner | Only through approved ownership rules | No | No | No |

\* An Admin cannot assign `owner`, change an existing owner's role, or grant authority above their own.

Still to confirm:

- Collection deletion by Editors.
- Environment-specific write and delete permissions.
- Invitation approval rules.
- Whether Admins can promote users to Admin.

This matrix must be reviewed and finalized before implementing project membership and resource authorization.

## 7. Project membership

**Status:** Future implementation.

A project membership associates one user with one project and one project role.

Membership and role assignments must be persisted and enforced server-side.

Invariants:

- A project member has only the permissions assigned for that project.
- Membership in Project A never implies access to Project B.
- Invites do not grant access until the invitation is validly accepted or activated under the chosen workflow.
- Membership removal or role changes must affect subsequent authorization decisions; cache invalidation and token freshness must not allow stale privileges.
- A user may be a member of several projects without any global project role.

Project membership invitations are distinct from server-account activation invitations.

The exact membership and invitation schema, pending and active states, and invitation expiration policies remain subject to future implementation design.

## 8. Ownership and administrative authority

**Status:** Future implementation.

Ownership is deliberately distinct from administration.

- **Owner** may delete the project or initiate ownership transfer, subject to safeguards.
- **Admin** manages ordinary project operations and permitted memberships but cannot delete the project or transfer ownership.
- No member, including an Admin, can take ownership simply by changing a role.
- Project deletion must require reauthorization and a deliberate confirmation mechanism appropriate to the API.
- Ownership transfer must validate the intended recipient and must not leave a project ownerless.

**Ownership cardinality remains open:** single owner versus multiple owners must be decided before implementing transfer and owner-removal rules.

Until then, do not hardcode a single-owner or multi-owner database constraint.

## 9. Personal collections and other resource scopes

**Status:** Future implementation.

Some resources may be personal to a user rather than shared with a project.

- A personal collection is accessible only to its authorized owner unless a defined sharing feature explicitly permits otherwise.
- A project role is not permission to access another user's private collection.
- Project collections inherit their authorization context from their project, with any explicitly defined collection constraints applied additionally.
- Direct object lookup, search, export, synchronization, and bulk operations must enforce the same resource-scope checks.

The broader product design also considers global, project-level, and collection-level environments.

Environment visibility follows the agreed top-down design direction: collection-local values are not automatically accessible to the parent project.

This document addresses who may access resources rather than finalizing how environment variables resolve.

The exact meaning of global scope, collection-specific visibility, personal overrides, multiple environments, secret-value read permissions, and variable precedence remain separate open decisions.

## 10. Authentication, credentials, and sessions

### 10.1 Authentication boundary

Authentication establishes the actor's identity. Authorization decides whether that actor may perform an action on a particular resource.

Every protected operation must:

- Authenticate the supplied credential.
- Validate the associated account and session state.
- Enforce credential expiration and revocation.
- Enforce applicable account restrictions.
- Authorize the specific requested operation.

Client-provided identity, role, membership, and ownership fields are not trusted authorization facts.

### 10.2 Password policy

The password policy follows the agreed security rationale of NIST and OWASP guidance while preserving Restling-specific requirements.

| Policy | Requirement |
| --- | --- |
| Minimum length | 15 characters |
| Maximum length | 64 characters |
| Spaces and passphrases | Allowed |
| Unicode | Allowed |
| Special characters | Allowed |
| Mandatory character classes | Not required |
| Common or compromised passwords | Rejected through the selected offline blocklist |
| Password hashing | Argon2id |
| Unicode normalization | NFC |
| Silent truncation | Forbidden |
| Periodic forced password rotation | Not required without a security reason |

The same password policy applies to:

- Initial administrator bootstrap.
- Account activation.
- Authenticated password changes.
- Password recovery.

Password validation must not require network access to a third-party service.

The local password blocklist is part of the users feature. Its provenance and maintenance information belong with the blocklist data documentation.

Passwords must never be stored in plaintext, reversibly encrypted, logged, or disclosed.

### 10.3 Login

The server authenticates users through their normalized email address and password.

Unknown accounts, incorrect passwords, pending accounts, and suspended accounts must follow non-enumerating authentication-failure behavior.

An eligible successful login creates a new login session and issues opaque access and refresh credentials.

Account restrictions that are disclosed to the client must be evaluated consistently with the established authentication contract.

Password-reset-required and active-session-limit responses must only be disclosed after successful password verification and appropriate account-state validation.

The independent mandatory-password-reset restriction is implemented
under F-07. It takes precedence over session-limit evaluation
and session-recovery credential issuance.

#### Login timing mitigation

**Status:** Implemented — F-13.

Login attempts against nonexistent accounts or accounts without a stored password hash must perform appropriate dummy password-verification work before returning invalid-credential responses.

Dummy verification must never authenticate an account or authorize credential issuance.

The login operation verifies a fixed synthetic Argon2id hash using the existing
password verifier and discards the result. It preserves the generic failure
response, F-09 audit attribution and transaction boundaries. No dummy verification
is added for malformed email input rejected before lookup or for non-login
password verification. The fixed hash must be kept compatible with the hashing
policy; regression tests check its parameters.

The rationale, alternatives, and limitations are recorded in DEC-001 of `ARCHITECTURE_DECISION_RECORD.md`.

This mitigation reduces password-verification timing differences. It does not establish complete resistance to all timing-based account-enumeration techniques and does not replace abuse protection.

### 10.4 Credential format and storage

Restling Server uses cryptographically random opaque bearer credentials.

JWT authentication is not part of the current implementation.

Raw bearer credentials are returned or delivered only through their authorized issuance mechanisms.

The database stores SHA-256 digests of securely generated authentication credentials rather than their usable raw values.

Credential digesting is distinct from password hashing. Passwords use Argon2id.

The server validates credential expiry, revocation, associated session state, account eligibility, and applicable restrictions.

Future access-credential format changes must preserve immediate server-side revocation and session-state enforcement.

Do not introduce a speculative credential-provider framework or implement JWT solely in anticipation of future requirements.

### 10.5 Authentication and credential defaults

The following defaults reflect the current implementation.

| Setting | Default |
| --- | --- |
| Access-token lifetime | 15 minutes |
| Absolute refresh-session lifetime | 7 days |
| Maximum active sessions per user | 2 |
| Restricted session-recovery credential lifetime | 5 minutes |
| Account activation credential lifetime | 24 hours |
| Password-reset credential lifetime | 30 minutes |
| Email-change verification credential lifetime | 30 minutes |

These values are configurable through the applicable environment settings.

Issued credential expiration timestamps must remain authoritative. Configuration changes must not implicitly extend previously issued credentials.

The actual environment-variable names and configuration examples are maintained in `.env.example`.

### 10.6 Login session semantics

A login session represents a successful authentication event, not a registered physical device.

Each successful new login creates a new session identifier.

A session has its own refresh credential and associated access credentials.

RS-003 does not implement persistent device registration, device fingerprinting, or physical-device identity.

Logging out and subsequently logging in from the same machine creates a new session.

Refresh-token rotation continues within the existing session and does not create a new login session.

### 10.7 Active-session limits

Active-session limits count unexpired, non-revoked login sessions.

Expired and revoked historical sessions do not count toward the active-session limit.

When the configured limit is reached:

- A new login is rejected.
- Existing valid sessions remain active.
- No existing session is automatically evicted.
- The eligible user may use the restricted session-recovery workflow.

The session-count and session-creation operations must be coordinated atomically under concurrency.

Independent application workers must not collectively bypass the configured session limit.

Credential expiration and session eligibility are enforced independently of scheduled cleanup.

### 10.8 Refresh-token rotation and replay detection

Each successful refresh operation must:

- Validate the supplied refresh credential.
- Validate the account and existing session.
- Issue fresh access and refresh credentials.
- Replace the previously usable refresh credential.
- Record consumed refresh-credential history.
- Preserve the existing session identifier.
- Preserve the absolute session expiration timestamp.

Refresh rotation must not extend the absolute refresh-session lifetime.

Reuse of a consumed refresh credential is treated as replay and causes revocation of the compromised session.

Concurrent refresh operations must not both successfully rotate the same refresh credential.

Refresh rotation, history persistence, and relevant session mutations must remain transactionally consistent.

### 10.9 Logout and session revocation

Logout revokes the current login session.

Revocation must immediately prevent further use of the session's access and refresh credentials rather than waiting for their expiration timestamps.

Other sessions remain valid unless an operation explicitly revokes them.

Ordinary users may manage their own sessions through the supported operations:

- List their sessions.
- Revoke an individual session.
- Revoke other sessions while preserving the current session.
- Revoke all their sessions.

Authorized system administrators may inspect permitted session metadata and revoke individual or all sessions of a target user.

Session-management responses must not disclose token digests, raw credentials, or unrelated users' private session information.

Retained expired and revoked session records may be exposed as permitted session history.

Session history must distinguish the current session where applicable.

User-initiated session revocation audit coverage is implemented
under F-08.

Successful session revocations and their corresponding security
audit records must be persisted within the same application
transaction.

Revoking other sessions preserves the current session and
outstanding session-recovery credentials.

Revoking all sessions includes the current session and invalidates
outstanding session-recovery credentials.

The audit event contracts are defined in Section 17.3.

### 10.10 Restricted session-limit recovery

When an eligible user provides valid login credentials but cannot create a session because the active-session limit is reached, the server may issue a restricted recovery credential.

The recovery credential:

- Is purpose-specific.
- Has a short, configurable lifetime.
- Is stored as a digest.
- Is associated with the eligible account.
- Cannot authorize ordinary authenticated application operations.

The recovery workflow permits the user to inspect eligible active sessions and explicitly choose a session to replace.

Successful recovery must atomically:

1. Validate the recovery credential and account eligibility.
2. Validate the selected existing session.
3. Revoke the selected session.
4. Create a replacement login session.
5. Issue ordinary access and refresh credentials.
6. Consume the recovery credential.

The client does not need to submit the password again or perform a separate ordinary login after successful recovery.

Invalid, expired, revoked, or consumed recovery credentials must not complete recovery.

Concurrent recovery attempts must not silently revoke an alternative session or bypass the active-session limit.

### 10.11 Authenticated password change

An authenticated user may change their own password after verifying their current password.

The proposed password must satisfy the established password policy and must differ from the current password.

Successful password change must:

- Store the new Argon2id password hash.
- Revoke all existing login sessions, including the current session.
- Invalidate applicable outstanding password-reset, email-change, and session-recovery credentials.
- Record the corresponding security audit event.

Related mutations must be atomic.

The user must authenticate again after a successful password change.

Administrators cannot read or directly assign another user's permanent password through ordinary account-management operations.

### 10.12 Password recovery

Password recovery supports two authorized delivery mechanisms:

1. SMTP-based delivery to the registered email address.
2. Administrator-assisted manual delivery.

Both use the same underlying password-reset validation and completion operation.

#### SMTP-based recovery

When email recovery is available, public recovery requests must return a non-enumerating acceptance response without disclosing account existence or eligibility.

When SMTP or required recovery configuration is unavailable, the server must report recovery unavailability rather than falsely promise email delivery.

Public recovery requests are subject to application-level abuse controls.

#### Administrator-assisted recovery

An authorized system administrator may issue a manual password-reset link for an eligible account.

The raw reset credential must only be exposed through the authorized delivery workflow.

Issuing a manual reset credential does not independently set the mandatory-password-reset flag or revoke otherwise valid sessions.

Possession of a manually delivered reset credential does not establish verification of the account's email mailbox.

#### Reset credential policy

Password-reset credentials must be:

- Cryptographically random.
- Stored only as digests.
- Purpose-specific.
- Single-use.
- Subject to a configurable expiration timestamp.

The default lifetime is 30 minutes.

Replacement invalidates earlier unused reset credentials according to the applicable issuance policy.

#### Successful password reset

Successful reset must atomically:

1. Validate the reset credential and account eligibility.
2. Validate and store the new password.
3. Clear the password-reset-required flag.
4. Revoke existing login sessions.
5. Invalidate applicable outstanding security credentials.
6. Consume the reset credential.
7. Record the corresponding security audit event.

Successful password recovery must not automatically create a login session.

### 10.13 Email-address management

Changing an account's email address must preserve its immutable UUIDv7 identifier, account status, resource ownership, project memberships, and authorization assignments.

Email-address changes are separate from ordinary profile updates.

An unchanged email address must be treated as a no-op without unnecessary credential invalidation.

#### Self-service email change

An eligible authenticated user may request an email-address change after verifying their current password.

Self-service email changes require verification through the new email mailbox.

The existing email address remains the login identifier until successful completion of the verification workflow.

Requesting an email change does not itself revoke the user's valid sessions.

The server must:

- Normalize and validate the proposed email address.
- Enforce case-insensitive email uniqueness when requesting and completing an email change, including concurrent requests.
- Enforce applicable cooldown and delivery-attempt limits.
- Issue a purpose-specific, single-use verification credential.
- Store the verification credential only as a cryptographic digest.
- Deliver the verification link to the proposed new email address.
- Revalidate relevant account and security state before finalizing issuance.
- Support replacement and cancellation of outstanding email-change verification credentials.

A successfully issued replacement verification credential invalidates the earlier pending credential according to the workflow's replacement policy.

The default verification lifetime is 30 minutes and is configurable.

#### Successful email verification

Completion must revalidate the proposed email's uniqueness transactionally.

A competing account claim must not permit duplicate email addresses.

Successful completion must atomically:

- Update the account's email address and its normalized representation.
- Preserve the user's immutable identifier and account status.
- Consume the verification credential.
- Invalidate outstanding password-reset, email-change, and session-recovery credentials.
- Revoke all existing login sessions.
- Record the corresponding security audit event.

The user must authenticate again using the new email address.

Notification of the previous email address is a best-effort security notification. Failure to deliver this notification must not roll back an already completed email change.

#### Administrator-assisted email change

An authenticated, eligible system administrator may directly change the email address of an active or suspended account without verification through the new email mailbox.

The administrator must verify their own current password before performing the operation.

The operation must enforce normalized email uniqueness, account eligibility, identity preservation, and relevant concurrency safeguards.

A direct administrative email change must not be represented as independent verification of the new email mailbox.

Successful direct changes must atomically:

- Update the account's email address and its normalized representation.
- Preserve the user's immutable identifier and account status.
- Revoke all existing login sessions.
- Invalidate outstanding password-reset, email-change, and session-recovery credentials.
- Record the corresponding administrative security audit event.

The affected user must authenticate again using the new email address.

#### Pending-account email correction

An incorrectly entered email address on a pending account is handled through the dedicated pending-account invitation-correction workflow.

The operation must:

- Preserve the user's immutable identifier and pending account status.
- Enforce normalized email uniqueness.
- Invalidate earlier activation credentials.
- Issue a replacement invitation using the corrected email address.
- Apply the established invitation delivery and expiration policies.

#### SMTP-free operation

Self-service email changes requiring mailbox verification are unavailable when the necessary SMTP configuration is unavailable.

Authorized administrative email-address management and manual pending-account invitation correction remain available according to their applicable requirements.

Email-change verification and abuse-prevention settings are configurable where supported by the application.

### 10.14 One-time credential invariants

Account activation, password recovery, and email verification use purpose-specific one-time credentials.

A credential issued for one purpose must not authorize another purpose.

Credential validation must enforce:

- Correct purpose.
- Expiration.
- Revocation.
- Consumption state.
- Associated account eligibility.
- Operation-specific constraints.

Successful credential consumption and its associated security-state mutation must occur atomically.

A rejected password, conflicting email claim, or other failed business invariant must not leave a partially completed account mutation.

Credential-bearing links must use the configured trusted public application URL.

Raw credentials and complete credential-bearing URLs must not appear in diagnostic logs or unrelated application responses.

## 11. Enforcement and module responsibilities

Authorization is a **server-side application rule**, not merely a UI feature.

### 11.1 HTTP adapter

FastAPI routes and HTTP schemas are responsible for:

- External input validation.
- Credential extraction and dependency resolution.
- Application operation invocation.
- Response serialization.
- Ensure private values and secrets are not inadvertently returned, even after a resource-level authorization check has succeeded.
- Translation of application failures into HTTP responses.

HTTP adapters must not own business rules, authorization-policy decisions, feature-specific persistence queries, or application transaction policy.

### 11.2 CLI adapter

The administrator CLI is responsible for:

- Argument parsing.
- Interactive input.
- Infrastructure initialization and dependency wiring.
- Application operation invocation.
- Terminal output.
- Exit-status handling.

CLI adapters must not own account authorization rules, feature-specific persistence queries, maintenance business orchestration, or application transaction policy.

Infrastructure initialization and resource wiring do not constitute ownership of application business operations.

### 11.3 Application operations

The users feature application layer is responsible for:

- Account-management operations.
- Authentication and credential workflows.
- Authorization decisions.
- Business invariants.
- Workflow orchestration.
- Transaction ownership.
- Coordination of relevant audit events and security-state changes.

The application layer may contain multiple cohesive application modules. It is not required to consolidate every operation into a single `service.py` file.

Application operations must enforce the required authorization, resource scope, and business invariants before performing mutations or disclosing protected information.

Do not introduce an additional architectural layer merely to coordinate existing application operations.

Application operations should remain reusable across external adapters where appropriate, without weakening adapter-specific security requirements.

### 11.4 Persistence

Persistence code is responsible for:

- SQLAlchemy mappings.
- Database access and queries.
- Persistence constraints.
- Explicit persistence operations.

Persistence code must not define HTTP contracts, CLI presentation, or authorization policy based on untrusted inputs.

Persistence helpers must not independently commit outside their defined transaction contract.

### 11.5 External delivery boundaries

SMTP delivery is an external infrastructure boundary.

Email-delivery implementation must remain independent of HTTP response formatting and CLI presentation.

External delivery operations should not unnecessarily hold database transactions or locks open.

Where a workflow performs external work between application transactions, relevant account state and business invariants must be revalidated before finalizing the operation.

### 11.6 Cross-feature authorization

Project features remain responsible for their project behavior. Collections and environments remain responsible for their resource behavior.

Shared authorization logic should be extracted only when repeated, concrete use cases justify it.

Avoid a generic policy engine, speculative provider registry, or new interface hierarchy solely for imagined future requirements.

### 11.7 Deferred architectural refinement

The current users feature requires internal architectural refinement under DW-003.

This work addresses:

- Cohesion of application operations.
- HTTP adapter responsibility boundaries.
- CLI adapter responsibility boundaries.

The refinement does not introduce an additional application layer or alter the established module ownership, dependency direction, persistence model, or public contracts without an explicitly approved decision.

The rationale is recorded in DEC-002 of `ARCHITECTURE_DECISION_RECORD.md`.

The final internal module decomposition remains deferred.

## 12. Database and transaction design constraints

### 12.1 Persistence foundation

The users feature uses:

- PostgreSQL.
- Synchronous SQLAlchemy 2.x sessions.
- Alembic-managed schema migrations.
- Server-generated UUIDv7 identifiers.
- Timezone-aware lifecycle and expiration timestamps.

The implemented persistence model covers:

- User accounts.
- Login sessions.
- Access credentials.
- Refresh-credential history.
- One-time credentials.
- Restricted session-recovery credentials.
- Password-recovery abuse-prevention records.
- Email-change delivery-attempt records.
- Historical security audit records.

Exact physical table definitions, column names, constraints, and indexes are maintained through the SQLAlchemy models and Alembic revisions.

This document defines the required persistence semantics rather than duplicating the physical schema.

### 12.2 Transaction ownership

Application operations own write transaction boundaries.

Related security-state changes must commit together or roll back together where required by the operation.

Persistence helpers may flush changes when necessary but must not independently commit outside their defined responsibilities.

Database sessions must be explicitly scoped and must not be shared across concurrent operations.

### 12.3 Concurrency safeguards

Database constraints and explicit concurrency controls must protect application invariants under concurrent execution.

Concurrency-sensitive operations include:

- Initial administrator bootstrap.
- Normalized email uniqueness.
- Authentication-eligible-administrator protection.
- Account activation and invitation replacement.
- Login-session limits.
- Refresh-token rotation.
- Session-limit recovery.
- Account suspension, restoration, and deletion.
- Password and email-address changes.
- Abuse-prevention counters and delivery-attempt limits.
- Credential consumption.
- Authentication-data maintenance.

Changes to lock acquisition order must be reviewed carefully to preserve consistency and avoid introducing deadlocks.

### 12.4 Historical security records

Historical security audit records must remain independent of associated account deletion.

Audit actor and target account identifiers are retained as historical references rather than cascading foreign-key dependencies on current user accounts.

Password-recovery abuse-prevention records are also independent of account deletion and follow their own retention policy.

### 12.5 Future membership and ownership persistence

Future schemas must represent user identity, project membership, role assignment, and ownership without conflating these concepts.

Required future constraints include:

- Valid user and project membership relationships.
- Appropriate membership uniqueness.
- Ownership invariants under concurrent updates.
- Atomic membership and ownership changes.
- Explicit resource-deletion and retention behavior.

Do not prematurely define tables for arbitrary custom roles, per-user overrides, or unapproved ownership cardinality.

## 13. Authorization failure and information disclosure

Unauthenticated requests must receive an appropriate authentication failure.

Authenticated requests lacking permission must be denied.

For private resources, use consistent authorization-failure behavior that does not disclose inaccessible records unnecessarily.

Never allow resource enumeration through list endpoints, filtering, direct object lookup, search, export, or synchronization.

Never reveal secret environment values merely because a user can inspect environment metadata.

### 13.1 Authentication and authorization outcomes

The initial application contracts use the following general HTTP semantics:

| HTTP status | Meaning |
| --- | --- |
| `400` | Invalid application request or credential where specified by the contract |
| `401` | Missing, invalid, expired, or otherwise unacceptable authentication |
| `403` | Authenticated or appropriately verified actor is denied by an applicable security restriction |
| `404` | Resource not found or inaccessible where non-disclosure is required |
| `409` | Conflict with a business or lifecycle invariant |
| `422` | Request validation or specified policy-validation failure |
| `503` | Required application capability or infrastructure is unavailable |

Exact endpoint-specific outcomes remain governed by the corresponding API contracts.

Application-level login rate limiting will introduce the agreed `429` behavior when DW-001 is implemented.

### 13.2 Authentication-sensitive responses

Authentication-sensitive responses must use appropriate cache-control headers.

Raw credentials may be exposed only through authorized issuance or manual-delivery workflows.

Responses must not expose:

- Passwords.
- Password hashes.
- Authentication credential digests.
- Internal exceptions or stack traces.
- Database error details.
- Unauthorized security metadata.
- Unrelated accounts' private information.

### 13.3 Error contracts

Application errors use the established structured error envelope with a stable error code and a human-readable message.

Error messages must not disclose sensitive distinctions that allow unauthorized account or credential enumeration.

The generated OpenAPI specification and endpoint-specific documentation define the detailed public API contracts.

## 14. Tests and security invariants

### 14.1 RS-003 acceptance coverage

User-management validation must cover:

1. Initial administrator bootstrap and concurrency protection.
2. Authorized account provisioning and activation.
3. Normalized email uniqueness.
4. Invitation expiration and replacement.
5. Account suspension, restoration, and mandatory password-reset restrictions.
6. Authentication-eligible-administrator protection.
7. Permanent account deletion and preservation of security history.
8. Password policy and password hashing.
9. Authenticated password changes.
10. SMTP-based and administrator-assisted password recovery.
11. Verified and administrative email-address changes.
12. Profile-update restrictions.
13. Authentication and account-state restrictions.
14. Opaque credential issuance and digest storage.
15. Refresh-token rotation and replay detection.
16. Logout and session revocation.
17. Session listing and cross-user authorization boundaries.
18. Concurrent active-session-limit enforcement.
19. Restricted session-limit recovery.
20. Implemented abuse-prevention controls.
21. Security auditing and retention.
22. Credential cleanup and maintenance behavior.
23. HTTP response contracts and sensitive-information protection.
24. Configuration validation and SMTP safeguards.
25. PostgreSQL constraints, migrations, rollback, and concurrency behavior.

Approved pending functionality must be validated when its implementation is completed.

Deferred login-abuse controls, audit-log retrieval and other deferred improvements require corresponding acceptance coverage when implemented. Client integration evidence is tracked in `CLIENT_INTEGRATION_TESTING.md` and does not replace server regression or operational validation.

### 14.2 Future project authorization coverage

Tests for project and resource authorization must cover at least:

1. Each predefined project role's allowed and denied operations.
2. A user with different roles in two projects.
3. Missing project membership, removed membership, and suspended accounts.
4. Denial of cross-user private collection access.
5. Denial of cross-project resource reads, writes, and guessed identifiers.
6. Project Admin blocked from deleting projects or transferring ownership.
7. Ownership-transfer validation, rollback, and concurrent-change safety after cardinality rules are decided.
8. Privilege-escalation attempts through modified role or owner fields.
9. Collection and environment list, export, and synchronization endpoints applying consistent authorization rules.
10. Secret-value redaction and appropriate audit recording.

These requirements apply when the corresponding resource capabilities are introduced.

### 14.3 Testing principles

Use pytest for behavioral tests and PostgreSQL integration tests for database constraints, transactions, and concurrency-sensitive behavior.

Use real internal concrete collaborators where practical.

Mock genuine external services and infrastructure boundaries, including controlled SMTP delivery boundaries.

Do not modify production architecture, introduce unnecessary interfaces, alter visibility, or remove final declarations solely to accommodate testing or mocking tools.

Do not substitute SQLite for PostgreSQL when validating PostgreSQL-specific behavior.

Prefer existing automated test evidence when it adequately demonstrates the required behavior. Add tests for meaningful coverage gaps, confirmed defects, or changed contracts rather than duplicating existing tests unnecessarily.

### 14.4 Operational and frontend validation

Operational acceptance is separate from automated regression testing.

Database readiness, restart persistence, infrastructure-failure handling, scheduled maintenance, SMTP operation, and deployment-specific safeguards must be verified according to `OPERATIONAL_VALIDATION.md`.

Comprehensive API validation and initial frontend integration must verify the client-visible user-management workflows.

Credential-handling behavior must remain consistent between the server and its authorized clients.

## 15. Open decisions and deferred implementation

### 15.1 Remaining design decisions

Resolve the following before implementing the relevant capabilities:

- General system-role administration and additional administrator provisioning workflows.
- Emergency or break-glass administrative access.
- Multi-factor authentication requirements.
- Single versus multiple project owners.
- Exact project membership invitation lifecycle and management permissions.
- Final capability mappings and Editor/Viewer rights.
- Whether collections require independent memberships or sharing rules.
- Personal versus shared environment scope.
- Environment-secret access, storage, encryption, and key management.
- Environment-variable precedence and resolution.
- Future resource API contracts and database relationships.
- Synchronization authorization, versioning, and conflict policy.

Until decided, these are not implicit permissions or implementation requirements.

### 15.2 Deferred implementation

The following work is explicitly deferred:

| Reference | Subject |
| --- | --- |
| DW-001 | Application-level login rate limiting and associated abuse-prevention safeguards |
| DW-002 | Authorized administrative audit-log retrieval API |
| DW-003 | Users-feature architectural refinement |
| DW-004 | Invitation delivery reliability and retry semantics |

The authoritative deferred-work scope, sequencing, and completion requirements are maintained in `DEFERRED_WORK.md`.

Deferred functionality must not be represented as implemented.

### 15.3 Approved RS-003 remediation

The following acceptance-review findings are included in the
approved RS-003 remediation scope:

| Finding | Subject | Status |
| --- | --- | --- |
| F-07 | Independent mandatory password-reset operation and login restriction | Implemented |
| F-02 | Audit coverage for denied last-administrator suspension | Implemented |
| F-08 | Audit coverage for user-initiated session revocations | Implemented |
| F-09 | Missing account-creation, activation, and login audit events | Implemented |
| F-11 | Sensitive configuration-validation error redaction | Implemented |
| F-12 | Independent database-readiness endpoint | Implemented |
| F-13 | Login password-verification timing mitigation | Implemented |
| F-14 | Database statement-parameter redaction | Implemented |

All approved remediation items are implemented and have passed automated
regression validation and scoped local operational acceptance (section 15.4).

These items are not additional future-feature design decisions.

### 15.4 Development acceptance reconciliation

The A-02 review of the original 30 RS-003 acceptance criteria at revision
`428612454c36861a694c97d1cbf661bb4929baa5` classified 25 as accepted within the
approved implementation scope (AC-01–19, AC-23–27 and AC-29), two as having
completed remediation but awaiting operational evidence (AC-28 and AC-30), and
three as intentionally deferred (AC-20–22 under DW-001). AC-23 acceptance
covers event recording and retention, not the deferred DW-002 retrieval API.
The baseline GitHub CI run passed 1,331 tests.

A-04 local smoke testing on 2026-12-05 at revision
`eb007258c9470846429bc4914a2c3a3d47b57d89` passed all six scoped scenarios,
with additional successful SMTP password recovery. AC-28 and AC-30 are
accepted within the development scope on the basis of this evidence and the
verified regression suite. The final development classification is 27 accepted,
zero partially accepted and three intentionally deferred (AC-20–22).
The evidence and accepted limitations are recorded in section 7.1 of
`OPERATIONAL_VALIDATION.md`. Approval of this record does not establish
completion of comprehensive API, frontend or production validation.

These classifications are not production certification or evidence that each
live scenario has been executed. Apply the current approved requirements where
original wording has been superseded. In particular, AC-06 protects the last
**authentication-eligible** administrator; AC-11 follows the current email-change
session-revocation policy rather than the original session-preservation wording.
Future resource ownership and project authorization remain outside RS-003.

A-01 observations A01-01, A01-02 and A01-03 are tracked in DW-003, DW-001 and
DW-004 respectively. Integration scenario CIT-001 records client refresh-token
coordination; it is not a server defect. Outstanding operational checks and
deployment-specific obligations remain in `OPERATIONAL_VALIDATION.md`.
Reassess any newly established critical security, data-integrity or fundamental
authentication defect before merge.

## 16. Implementation sequence and change control

The subsystem implementation proceeds incrementally:

1. Establish server-side identity, account lifecycle, authentication, and security-state persistence.
2. Complete approved RS-003 remediation and automated regression validation.
3. Perform database, local operational, and comprehensive API validation.
4. Complete initial frontend integration.
5. Undertake the deferred users-feature architectural refinement under DW-003.
6. Define project ownership cardinality and the final permission matrix before implementing project membership APIs.
7. Implement project membership and scoped role checks with denial tests.
8. Apply authorization consistently to collections and environments as those capabilities are introduced.
9. Specify synchronization-specific permissions and conflict behavior before implementing synchronization.

Before changing documented module responsibilities, directory ownership, public contracts, or dependency direction:

- Explain why the change is necessary.
- Identify the affected repository paths.
- Describe the architectural consequences.
- Propose the smallest compatible change.

Significant engineering decisions must be recorded in `ARCHITECTURE_DECISION_RECORD.md` where appropriate.

Do not introduce speculative infrastructure or general-purpose abstractions before concrete requirements justify them.

## 17. Security auditing and retention

### 17.1 Security audit purpose

Security auditing records significant account-management, authentication, and administrative events.

Audit records must provide useful historical security context without disclosing credentials or unnecessarily sensitive account information.

Audit information must remain available according to the retention policy even after the associated account has been permanently deleted.

### 17.2 Audit record semantics

A security audit record contains the applicable information identifying:

- The actor, when known.
- The target account, when known.
- The action performed or attempted.
- The occurrence timestamp.
- Safe, operation-specific metadata.

Actor and target references are historical account identifiers.

Unknown or unauthenticated actors must not be represented by fabricated account identifiers.

Audit metadata must not contain:

- Plaintext passwords.
- Password hashes.
- Raw bearer credentials.
- Authentication credential digests.
- Complete credential-bearing URLs.
- Unnecessary email addresses or private profile information.
- Unrestricted request or response payloads.

### 17.3 Audit event coverage

The established audit policy covers security-relevant events relating to:

- Account creation and activation.
- Profile changes.
- Password changes and recovery.
- Mandatory password-reset restrictions.
- Email-address changes.
- Account suspension and restoration.
- Permanent account deletion.
- Administrative session revocation.
- Self-service session revocation.
- Session-limit recovery.
- Successful and failed authentication.
- Authentication restricted by active-session limits.
- Relevant denied administrative operations.

Account creation, activation, and password-login audit coverage
is implemented under F-09:

| Operation | Audit action | Actor | Target | Event metadata |
| --- | --- | --- | --- | --- |
| Initial administrator bootstrap | `user.created` | None | Created account | `source`: `bootstrap` |
| Administrator creates account | `user.created` | Administrator | Created account | `source`: `administrator` |
| Account activation | `user.activated` | Activating user | Activating user | Empty |
| Successful login | `user.login.succeeded` | Verified user | Verified user | `session_id` (string) |
| Invalid credentials | `user.login.failed` | None | Known account, otherwise None | `reason`: `invalid_credentials` |
| Session limit reached | `user.login.session_limit_reached` | Verified user | Verified user | `active_session_count`, `max_active_sessions` |
| Mandatory password-reset restriction | `user.login.password_reset_required` | Verified user | Verified user | Empty |

Account creation, activation, normal login credential issuance,
and session-recovery credential issuance must commit atomically
with their corresponding audit events. Failed audit persistence
must roll back the associated mutations and propagate.

Invalid credentials (including malformed email addresses reaching
the application operation) and mandatory-reset restrictions are
recorded in separate transactions after the rejected authentication
transaction ends. No authenticated actor is attributed to invalid
credentials. Unknown accounts have no fabricated target identifier.
All invalid-credential failures use the same public error and generic
audit reason, regardless of account existence or eligibility.

Rejected creation and activation requests do not generate successful
creation or activation events. Session-limit restriction records
issuance of a restricted recovery credential, not a successful
normal login. Mandatory-reset restriction precedes session-limit
evaluation and does not issue either credential type.

Account creation audit records describe persisted accounts, not
subsequent invitation delivery. Initial bootstrap creates an active
administrator and records creation without a separate activation event.

This password-login contract applies to the session-establishing
application operation, not HTTP payload validation, refresh, session
recovery or privileged CLI password verification. No raw credentials,
credential digests, email addresses or private profile data are
included in these events. Gateway abuse controls and independent
audit retention remain necessary; application-level login abuse protection
remains deferred under DW-001.

Denied last-administrator suspension audit coverage is
implemented under F-02.

The `user.suspension.denied` audit event records suspension
attempts rejected by the authentication-eligible-administrator
safeguard.

The event records the initiating administrator, the target
account, and the metadata reason `last_administrator`.

The denial audit must be persisted in a separate transaction
after the rejected suspension transaction has been rolled back.

Denied suspension must preserve the existing account state
and authentication credentials.

Authorization failures and other suspension eligibility
failures must not generate this safeguard-specific audit event.

Denial-audit persistence failures must propagate without
changing the target account or its authentication credentials.

Mandatory password-reset audit coverage is implemented under
F-07:

- `user.password_reset_required`: Successful mandatory
  password-reset enforcement, recorded atomically with the
  associated account and credential mutations.
- `user.password_reset_required.denied`: Enforcement rejected
  by the last-administrator safeguard, recorded separately
  after the rejected mutation transaction has been rolled back.

Successful enforcement does not require additional event
metadata. Denied enforcement records the reason
`last_administrator`.

Authorized idempotent enforcement requests do not create
duplicate successful enforcement audit events.

Self-service session revocation audit coverage is implemented
under F-08:

| Operation | Audit action | Event metadata |
| --- | --- | --- |
| Logout | `user.session.logout` | `session_id` |
| Individual session revocation | `user.session.revoked` | `session_id` |
| Revoke other sessions | `user.sessions.others_revoked` | `revoked_count` |
| Revoke all sessions | `user.sessions.revoked` | `revoked_count`, `revoked_recovery_count` |

For self-service revocation events, the authenticated user's
identifier is recorded as both the actor and the target.

Individual session revocation records the affected session
identifier as a string.

Bulk session revocation records one aggregate audit event per
successful operation rather than one event per revoked session.

The `revoked_count` metadata value records the number of login
sessions revoked by the operation.

The `revoked_recovery_count` metadata value records the number
of previously unconsumed and non-revoked session-recovery
credentials invalidated by the revoke-all-sessions operation.

Revoking other sessions does not invalidate outstanding
session-recovery credentials.

Revoking an already-revoked or expired individual session and
revoking other sessions when none are eligible are idempotent
operations that do not generate additional audit events.

Requests rejected because of invalid authentication, missing
sessions, or session ownership restrictions must not generate
successful session revocation audit events.

Logout and revoke-all-sessions invalidate the requesting
session. Repeated requests using the invalidated access
credential must be rejected.

Successful session revocation, applicable recovery-credential
revocation, and audit persistence must occur within the same
application transaction.

Audit persistence failures must propagate and roll back all
associated credential mutations.

Session revocation audit metadata must not contain raw
credentials, credential digests, passwords, or unrelated
private account information.

Exact event names and metadata contracts must remain consistent with their corresponding implementation and approved remediation decisions.

### 17.4 Transactional audit consistency

Successful security-relevant account mutations and their audit records must be persisted within the same application transaction where appropriate.

Where a rejected operation rolls back its write transaction, the required denial audit event must be recorded separately so that the rollback does not remove the historical record.

Failed authentication audit records must not depend on a successful account mutation.

Audit persistence failures must not be silently suppressed.

### 17.5 Audit access

Audit recording, persistence, and retention are implemented.

A dedicated administrator-facing audit-log retrieval API remains deferred under DW-002.

Future audit retrieval must:

- Require appropriate system-administrator authorization.
- Provide bounded, paginated access.
- Preserve historical actor and target identifiers.
- Expose only permitted metadata.
- Remain read-only through the administrative retrieval API.

General administrative audit modification or deletion endpoints are not part of the agreed design.

### 17.6 Retention policy

Credential validity and historical record retention are separate concerns.

Expiration and revocation must prevent credential use immediately, independently of physical cleanup.

The current retention defaults are:

| Record category | Default retention | Configuration |
| --- | --- | --- |
| Expired access credentials | 1 hour | Configurable |
| Inactive login sessions and associated history | 30 days | Configurable |
| Historical one-time credentials | 30 days | Configurable |
| Historical session-recovery credentials | 30 days | Configurable |
| Password-recovery abuse-prevention records | Required abuse-control observation period | Derived from applicable policy |
| Email-change SMTP delivery attempts | 1 hour | Fixed |
| Historical security audit records | 365 days | Configurable |

Retention settings must preserve the security guarantees of the relevant authentication and recovery workflows.

Cleanup must not remove still-valid credentials or history required for active-session replay detection.

Exact configuration names are maintained in `.env.example` and the administrator documentation.

### 17.7 Authentication-data maintenance

Authentication-data maintenance is performed through the administrator CLI:

```bash
uv run restling-admin cleanup-auth
```

The maintenance operation covers the seven implemented cleanup categories.

Maintenance must:

- Remove only records eligible under the applicable retention policy.
- Use bounded batches.
- Preserve active authentication records.
- Preserve required historical security information.
- Support safe repeated execution.
- Prevent unsafe overlapping executions.
- Report failures to the operator.
- Preserve committed progress where independent cleanup transactions are appropriate.

The command is intended to be executed hourly by an external scheduler.

API workers must not independently start competing authentication-maintenance schedules.

Actual scheduler configuration and execution remain deployment-specific operational verification requirements.

Delayed or failed maintenance must not extend credential validity or restore revoked credentials.

## 18. Abuse prevention and deployment safeguards

### 18.1 Production abuse protection

Production deployments must enforce authentication and credential-recovery abuse protection at a trusted reverse proxy or API gateway.

This requirement applies even while application-level login rate limiting remains deferred.

Application-level abuse controls supplement rather than replace deployment-level protection.

### 18.2 Application-level login rate limiting

**Status:** Deferred — DW-001.

The previously agreed login-abuse design remains the basis for its future implementation.

The detailed thresholds, observation windows, restriction duration, identifier protection, concurrency requirements, and implementation boundaries are maintained in the deferred-work record.

Do not expose unimplemented login-rate-limiting settings as supported configuration.

Do not introduce Redis or a generalized provider system before concrete implementation requirements justify them.

### 18.3 Password-recovery abuse prevention

Password-recovery abuse controls are implemented using persistent PostgreSQL-backed records.

The current defaults are:

| Setting | Default |
| --- | --- |
| Per-email recovery cooldown | 60 seconds |
| Maximum recovery attempts per email per rolling hour | 5 |
| Maximum recovery attempts per source IP per rolling hour | 20 |

Recovery abuse controls must remain effective across concurrent requests and application workers.

Public recovery responses must not disclose whether the requested account exists or is eligible for recovery.

Abuse-prevention records follow their own retention requirements and must not be implicitly removed through account deletion.

### 18.4 Email-change abuse prevention

Verified email-address changes use persistent abuse-prevention controls.

The current defaults are:

| Setting | Default |
| --- | --- |
| Cooldown between successful email-change requests | 60 seconds |
| Maximum successful requests per user per rolling hour | 5 |
| Maximum SMTP delivery attempts per user per rolling hour | 10 |

Failed SMTP deliveries count toward the delivery-attempt limit.

Concurrent requests must not collectively bypass the applicable limits.

The user must not be able to bypass email-change safeguards by issuing repeated requests from different application workers.

### 18.5 Trusted client IP addresses

Client IP information used for abuse prevention must be obtained from the direct connection or explicitly trusted deployment infrastructure.

Untrusted client-supplied forwarding headers must not be accepted as authoritative source IP information.

Missing or invalid client IP information must be handled safely rather than replaced with fabricated fallback addresses.

Reverse-proxy configuration must prevent untrusted clients from bypassing required proxy-level safeguards.

### 18.6 Trusted application URLs

Credential-bearing activation, password-reset, and email-verification links must use explicitly configured trusted public application URLs.

Trusted public URLs must:

- Use HTTPS outside permitted loopback development environments.
- Exclude embedded authentication credentials.
- Exclude arbitrary query strings and fragments.
- Be validated before use.

The server must not generate trusted credential-bearing URLs from arbitrary request host or forwarding headers.

### 18.7 Optional SMTP operation

Restling Server must support deployments with and without SMTP.

When SMTP is configured:

- Validate the required SMTP settings.
- Require the configured sender address.
- Require authentication credentials to be configured together when authentication is used.
- Require encrypted transport outside permitted local development environments.
- Validate TLS certificates through the applicable transport configuration.
- Prevent plaintext SMTP authentication.

SMTP delivery failure must be handled safely.

The server must not automatically disclose raw credentials through manual delivery merely because an SMTP delivery attempt failed.

Successful SMTP submission does not guarantee inbox delivery.

When SMTP is unavailable, authorized administrator-assisted account activation and password recovery remain supported.

Unrelated authentication and account-management operations must not depend on SMTP availability.

### 18.8 Diagnostic information protection

Configuration-validation errors must not unnecessarily expose sensitive input values.

Database diagnostic output must not unnecessarily expose bound SQL statement parameters.

F-11 is implemented: settings validation hides input values in rendered
Pydantic errors. Application startup and online migrations use a shared
configuration loader that rejects invalid configuration with a fixed diagnostic,
without chaining the original validation or settings-source exception.
Administrator CLI commands retain their generic configuration error messages
and also handle settings-source errors.

Structured validation errors and custom validation messages may still contain
sensitive data. Operational entry points must not log or serialize raw validation
exceptions, their structured details, or their original input values. Diagnostic
systems that capture local variables require separate deployment safeguards.

F-14 is implemented: the shared engine factory unconditionally enables
SQLAlchemy's `hide_parameters=True` for the application, administrator CLI,
and online migrations. This hides bound parameter representations in SQLAlchemy
statement logs and rendered statement exceptions while retaining SQL structure.
It does not change query execution or transaction behavior.

Raw exception attributes (including `.params` and `.orig`), driver messages,
SQL literals, query result logging, server-side logs and local-variable capture
are not sanitized by this setting. Do not log or serialize raw exception data,
sensitive SQL literals or query results. Configure diagnostic systems and
PostgreSQL logging separately to protect sensitive information.

Database driver and server-side diagnostic output must also be handled appropriately. Statement-parameter redaction alone is not a universal guarantee that every database error is free of sensitive information.

### 18.9 Operational verification

Application deployment must preserve authentication and account-management semantics.

Verify:

- Persistent authentication state across ordinary restarts.
- Immediate enforcement of credential expiry and revocation.
- Process liveness independently of database readiness.
- Safe failure and recovery during database interruptions.
- SMTP-enabled and SMTP-free operation.
- External maintenance scheduling.
- Trusted proxy and secure transport configuration.
- Sensitive-information protection.

F-12 is implemented. The unauthenticated `/ready` endpoint uses the application-managed
PostgreSQL engine independently of `/health`. A successful `SELECT 1` probe returns
HTTP 200; connection, pool and SQL execution failures return a generic HTTP 503
without raw database diagnostics. Both readiness responses prohibit caching.
The probe releases its connection, and subsequent successful probes recover without
an application restart. Readiness does not establish migration or schema consistency.

Connection establishment and pool acquisition timeouts apply to the shared engine
(defaults: three seconds each). The readiness transaction uses a local statement
timeout (default: two seconds) that is reset when the transaction ends. These
configurable limits are not an end-to-end HTTP deadline; operational probe deadlines
and outage/recovery validation remain required.

Operational validation procedures and deployment-specific checks are maintained in `OPERATIONAL_VALIDATION.md`.

---

**Current subsystem principle:** Maintain a secure, cohesive user-management foundation with explicit authorization, persistent authentication state, controlled account lifecycle operations, and clear responsibility boundaries. Introduce resource authorization and additional infrastructure incrementally when their concrete requirements have been established.
