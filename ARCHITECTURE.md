# Restling Server — Architecture

- **Status:** Adopted architecture baseline — actively maintained
- **Repository:** `velukuberan/restling-server`
- **Last reviewed:** 2026-12-04

## 1. Purpose and authority

Restling Server provides the multi-user backend for the Restling API client. It supports centrally hosted and privately self-hosted deployments using the same application architecture and REST API contracts.

Its responsibilities include account management and, progressively, access-controlled projects, collections, environments, and
synchronization.

This document defines the intended **module boundaries, ownership, dependency rules, and execution model**. `TECHNICAL_REQUIREMENTS.md` defines selected technologies and capabilities; `CODING_STANDARDS.md` defines implementation and quality rules. This document does not itself approve an endpoint catalogue, data schema, authentication protocol, permission matrix, or sync conflict algorithm.

The architecture is an actively maintained baseline, not a commitment to implement all planned modules immediately. Introduce files and packages when the first real feature requires them.

Account management and authentication have been implemented under RS-003. Projects, collections, environments, and synchronization remain future implementation milestones.

### Supporting documentation

- [`ARCHITECTURE_DECISION_RECORD.md`](ARCHITECTURE_DECISION_RECORD.md) records significant engineering decisions, their rationale, alternatives, and consequences.
- [`DEFERRED_WORK.md`](DEFERRED_WORK.md) records intentionally postponed implementation and architectural refinement.
- [`OPERATIONAL_VALIDATION.md`](OPERATIONAL_VALIDATION.md) defines operational acceptance and deployment verification procedures.
- [`CLIENT_INTEGRATION_TESTING.md`](CLIENT_INTEGRATION_TESTING.md) records real-client integration acceptance scenarios.
- [`docs/architecture/USER_ROLE_MANAGEMENT.md`](docs/architecture/USER_ROLE_MANAGEMENT.md) defines identity, account management, roles, and authorization policies.

Supporting documents must remain consistent with the governing architecture and technical requirements. They must distinguish implemented behaviour, approved pending changes, and deferred functionality.

## 2. Architectural principles

1. **Cohesion over layers for their own sake.** Organize around meaningful capabilities. Keep each component small and responsible for a clear behavior.
2. **Explicit dependencies.** Dependency wiring and resource ownership must be visible. Avoid service locators and mutable global session state.
3. **Protected domain rules.** Business decisions and invariants should not rely on FastAPI request objects, HTTP status codes, or database session lifecycle mechanics.
4. **Pragmatism.** Do not introduce interfaces, base classes, event buses, generic repositories, factories, or adapter hierarchies without an actual requirement.
5. **Strong access boundaries.** Authentication is not authorization; protect resource ownership and sharing at the level of each operation.
6. **One consistent write transaction.** A use case that changes related records controls its transaction as a unit.
7. **No speculative migration architecture.** The initial implementation is synchronous. Do not design bridge layers for a hypothetical async rewrite.
8. **Incremental evolution.** Start with user management, add other capabilities when their scope and contracts have been agreed.

## 3. System context

```text
Restling desktop client / other authorized clients
                     |
                  HTTPS
                     |
          Restling Server (FastAPI)
                     |
          Application capabilities
                     |
       SQLAlchemy 2.x (sync Session)
                     |
               PostgreSQL

Controlled deployment step: Alembic -> PostgreSQL
```

The server is the authority for hosted accounts, resource permissions, and persisted synchronized state. Client-held identifiers or ownership assertions are never trusted without server-side verification.

The REST API is a server-facing interface; it is **not** the Restling client's HTTP execution engine. The desktop application's request-execution architecture is a separate concern.

## 4. Modular organization

Use a **feature-oriented modular monolith**: one deployable FastAPI application and one primary PostgreSQL database, with internal feature boundaries. This is a structural preference, not a microservice design.

The following is a representative architectural layout. The application infrastructure and users feature are implemented. Projects, collections, environments, and synchronization are planned feature boundaries and must be introduced only when their implementation requires them.

This layout describes architectural ownership rather than an exhaustive inventory of every source file.

```text
restling-server/
├── ARCHITECTURE.md
├── TECHNICAL_REQUIREMENTS.md
├── CODING_STANDARDS.md
├── ARCHITECTURE_DECISION_RECORD.md
├── DEFERRED_WORK.md
├── OPERATIONAL_VALIDATION.md
├── README.md
├── docs/
│   └── architecture/
│       └── USER_ROLE_MANAGEMENT.md
├── pyproject.toml
├── uv.lock
├── src/
│   └── restling_server/
│       ├── main.py
│       ├── core/
│       │   ├── config.py
│       │   ├── database.py
│       │   ├── dependencies.py
│       │   └── client_ip.py
│       ├── users/
│       │   ├── routes.py
│       │   ├── schemas.py
│       │   ├── service.py
│       │   ├── models.py
│       │   ├── dependencies.py
│       │   ├── cli.py
│       │   ├── invitations.py
│       │   ├── password_recovery.py
│       │   ├── email_change.py
│       │   ├── passwords.py
│       │   ├── tokens.py
│       │   └── ...
│       ├── projects/       # Planned
│       ├── collections/    # Planned
│       ├── environments/   # Planned
│       └── sync/           # Planned
├── migrations/
└── tests/
    ├── unit/
    └── integration/
```

Names such as `core`, `routes.py`, and `service.py` are conventions for clarity, **not** an instruction to create empty scaffolding or impose one service class per entity. Features may split responsibilities into additional files when the actual code warrants it. Do not add a shared `utils.py` or generic `BaseRepository` as a dumping ground.

### Application module cohesion

The application service layer represents an architectural responsibility rather than a requirement to maintain a single file named `service.py`.

A feature may organize its application operations into multiple cohesive, responsibility-oriented modules when justified by concrete implementation requirements.

Workflow orchestration, business invariants, authorization decisions, and transaction ownership remain responsibilities of the existing application layer. Do not introduce an additional orchestration or intermediary layer merely to coordinate application operations.

Refactor modules based on functional cohesion and responsibility boundaries rather than arbitrary file-size limits.

The agreed rationale is recorded in DEC-002 of [`ARCHITECTURE_DECISION_RECORD.md`](ARCHITECTURE_DECISION_RECORD.md).

The current users-feature architectural refinement remains deferred under DW-003 in [`DEFERRED_WORK.md`](DEFERRED_WORK.md). The final internal module structure will be determined during that implementation.

User identity and authentication initially belong to `users/`. Project ownership, membership, and project-role assignments belong to `projects/` when that feature is implemented. Authorization checks remain application-level rules of the operation being performed, using the responsible feature’s membership and scope decisions. Shared authorization behavior may be extracted only when concrete repeated use warrants it; do not precreate a dedicated permissions framework.

For the detailed user, role, and capability design, see [`docs/architecture/USER_ROLE_MANAGEMENT.md`](docs/architecture/USER_ROLE_MANAGEMENT.md).

## 5. Responsibility boundaries

| Boundary | Owns | Must not own |
| --- | --- | --- |
| FastAPI HTTP layer (`routes.py`, `schemas.py`) | Parse and validate external input; extract credentials; resolve dependencies; invoke application operations; serialize results; map errors to HTTP | Business rules, authorization policy decisions, feature-specific database queries, transaction-policy decisions |
| CLI adapter (`cli.py`) | Argument parsing; interactive input; infrastructure initialization and dependency wiring; application operation invocation; terminal output and exit-status handling | Business rules, authorization policy decisions, feature-specific database queries, application transaction ownership |
| Application feature logic (`service.py` or equivalent cohesive modules) | Use-case orchestration; business invariants; authorization decisions; transaction scope | HTTP-specific exceptions, HTTP response formatting, CLI argument parsing, terminal output, framework lifecycle |
| Persistence code (`models.py`, feature query functions/classes as needed) | SQLAlchemy mappings, database access, queries, persistence constraints | HTTP or CLI contracts, authorization policy decisions, commits outside its contract |
| Shared infrastructure (`core/`) | Configuration, engine/session creation, common technical facilities | Feature-specific business behaviour or generic abstractions with no users |
| Alembic (`migrations/`) | Versioned database schema evolution | Starting application services or migrating implicitly on every request |

**No mandatory repository interface or three-layer boilerplate:** A small feature may call a focused SQLAlchemy persistence function directly from its service. Introduce a dedicated repository class only if it provides meaningful cohesion or reuse. Regardless of the shape, keep SQLAlchemy session management and database query details from spreading into HTTP handlers and pure business rules.

Domain concepts may be represented by plain Python values/classes where that improves independence and clarity. Do not require a duplicate domain entity for every SQLAlchemy row merely to preserve theoretical purity. If ORM models are passed within an application feature, they remain internal and must not become the public API response contract by accident.

## 6. Dependency direction and feature collaboration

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

This diagram describes **runtime invocation**, not permission to couple every layer to every downstream implementation.

Rules:

- External adapters, including HTTP handlers and CLI commands, may depend on application operations and their respective interface contracts but must not implement business decisions or execute feature-specific database queries.
- External adapters may initialize and wire infrastructure dependencies where appropriate. Infrastructure initialization does not permit adapters to assume ownership of application transactions or feature-specific persistence operations.
- Application operations should be reusable across external adapters where appropriate, without weakening adapter-specific security requirements.
- Application modules must remain independent of HTTP and CLI presentation concerns.
- Application code may depend on concrete persistence collaborators where simplicity warrants it; no interface is required simply to enable mocking.
- Pure business-rule functions must not import FastAPI, Pydantic HTTP schemas, `HTTPException`, or SQLAlchemy session machinery.
- Persistence code must not import FastAPI routes or depend on HTTP status codes.
- Cross-feature calls must use a clear, documented application-level operation rather than reaching into another feature's private database implementation.
- For example, a collection operation must obtain project membership/scope authorization through the project feature’s application-level rules; it must not duplicate membership policy or query the project feature’s private persistence directly.
- Each feature still owns authorization for the resource operation it performs. Shared checks should not turn `core/` into a business-authorization module.
- Shared technical functionality goes in `core/` only when actually shared; avoid circular imports and a central all-knowing module.
- Test code follows production boundaries, not the reverse.

## 7. HTTP request and application lifecycle

For a typical database-backed request:

1. FastAPI receives and validates the request.
2. Framework dependencies resolve authentication context and create a request-scoped database session.
3. The route invokes the relevant feature operation.
4. The feature operation verifies identity, permissions, and business invariants.
5. The operation reads/writes through its persistence code; a write use case controls its transaction.
6. The route/HTTP error mapper translates the result or safe exception to a documented response.
7. The session is closed and released reliably, including on failure.

Use ordinary **`def` handlers** for blocking database-backed requests. Do not call blocking SQLAlchemy operations directly on an event loop inside `async def` handlers. Keep HTTP request and response Pydantic models separate from persistence mappings.

## 8. Database sessions and transactions

- Use SQLAlchemy 2.x **synchronous** `Session` with `sessionmaker`, backed by `psycopg` 3 and PostgreSQL.
- Initialize an engine and session factory as application/process infrastructure; create a fresh session for each independent request or task. A session is not thread-safe and must not be shared across concurrent requests.
- Scope sessions explicitly through context managers or FastAPI dependency cleanup. Always close them; roll back failed transactions.
- **Application use cases own write transaction boundaries**. A multi-step operation commits together or rolls back together.
- Persistence helpers should `flush()` when required, not commit independently unless explicitly defined as transaction-owning operations.
- Keep external HTTP calls, sleep, and unrelated slow work outside database transactions whenever possible.
- Configure connection pools against available database capacity and actual workloads. Do not prescribe numeric pool values until deployment characteristics are known.
- Avoid adding `AsyncSession`, `async_sessionmaker`, or an async-compatibility abstraction to the initial architecture.

**Migration policy:** Alembic revisions are reviewed, committed, and applied as controlled deployment steps. Production application startup does not perform ad hoc schema creation or run migrations independently in each worker.

## 9. Identity, authorization, and tenant boundaries

Restling Server uses **role-based authorization with capabilities**, inspired by WordPress. A successful login establishes identity, not permission to access arbitrary users, projects, collections, or environments.

- **System roles:** `administrator` and `user`. System administration does not automatically grant access to private project data or secrets.
- **Project roles:** `owner`, `admin`, `editor`, and `viewer`, assigned through membership in a particular project. A user can hold different roles in different projects.
- **Owner versus Admin:** The Owner has ownership-level authority, including project deletion and ownership transfer. An Admin manages ordinary project operations but cannot delete the project or transfer its ownership.
- **Capabilities:** Application operations evaluate the effective capability *and* the resource's scope; they do not authorize solely by comparing role names.
- **Private resources:** A personal collection is not accessible through another user's project role unless an explicit, authorized sharing mechanism exists.
- **Server-side authority:** Never trust client-submitted `owner_id`, role, membership, or resource scope as proof of access. Enforce checks consistently for reads, writes, lists, exports, and synchronization.
- **Initial scope:** Predefined roles and capability mappings; custom role creation and per-user overrides are excluded from the first implementation.
- **Isolation:** Test cross-user and cross-project denial, ownership controls, and privilege-escalation attempts.
- **Secrets:** Environment secrets and credentials need a specific access, storage, encryption/key-management, and redaction policy before implementation. Permission to view environment metadata does not automatically grant access to secret values.

Identity verification, authentication, opaque access and refresh credentials, session management, and account recovery are implemented within the users feature under RS-003.

The current implementation uses predefined system roles and application-level authorization checks. A generalized capability registry, project-scoped authorization, and resource-specific permission mappings remain future implementation concerns.

Outstanding user-management remediation and intentionally deferred functionality must be tracked explicitly and must not be represented as implemented behaviour.

**Authoritative subsystem design:** [`docs/architecture/USER_ROLE_MANAGEMENT.md`](docs/architecture/USER_ROLE_MANAGEMENT.md). Its role definitions, ownership boundaries, and outstanding decisions should not be duplicated in this top-level architecture.


### Administrator lifecycle safeguard

The server must preserve at least one authentication-eligible
system administrator.

For this safeguard, an authentication-eligible system
administrator is an account that satisfies all of the following:

- Has the `administrator` system role.
- Has the `active` account status.
- Does not require a mandatory password reset.

Account suspension, permanent deletion, and independent mandatory
password-reset enforcement must preserve this invariant.

Future system-role demotion operations must enforce the same
invariant before being introduced.

The safeguard applies to administrator self-actions as well as
actions against other administrators.

Relevant account lifecycle operations must be serialized using
the shared account-lifecycle locking mechanism. Eligibility checks
and associated state changes must occur within the protected
transaction.

The users feature owns this safeguard and its enforcement.

### Account deletion and resource ownership

Permanent account deletion is an administrator-only operation.
The users feature owns account deletion, authentication
invalidation, and the last-authentication-eligible-administrator
safeguard.

The deletion operation must:

- Serialize relevant administrator lifecycle operations.
- Revalidate authentication after acquiring the required locks.
- Preserve at least one authentication-eligible system administrator.
- Atomically remove the account and its dependent
  authentication records.
- Preserve historical security audit records.

The current implementation covers resources owned by the
users feature only.

When additional resource-owning features are introduced,
their implementation must extend the account deletion
safeguards to address ownership, retention, and referential
integrity requirements.

An account must not be permanently deleted until all
implemented resource-owning features have confirmed that
deletion is permitted.

Cross-feature deletion checks must use explicit application-level
operations exposed by the responsible features. The users
feature must not directly access another feature's private
persistence implementation.

Resource ownership transfer, retention, and deletion behavior
must be defined by the responsible feature. Account deletion
must not implicitly cascade into projects, collections,
environments, or other independently owned resources.

Do not introduce speculative deletion registries, event buses,
provider interfaces, or dependencies on unimplemented features.
Extend the deletion operation when concrete resource ownership
requirements are introduced.

## 10. Projects, collections, and environments

These are planned capability boundaries, **not yet finalized schemas**.

- **Projects:** Own project-level metadata and membership/ownership rules once project sharing is specified.
- **Collections:** Own collection metadata and request organization, including collection-specific access constraints.
- **Environments:** Own environment definitions, values, visibility, and secret policies; consumers resolve usable variables only after authorization.

The product discussions distinguish global, project-level, and collection-level environment scopes, with a top-down visibility principle and collection-local data not automatically exposed upward. This is a **design direction**, not a completed resolution algorithm or permission model. Before implementation, specify variable precedence, user-specific versus shared environments, multiple environments per collection, conflict behavior, and the exact definition of “global.”

Avoid encoding a speculative fixed relationship between every project, collection, and environment into database constraints before those semantics are agreed.

## 11. Synchronization boundary

Synchronization is a planned capability of Restling Server, regardless of whether the server is centrally hosted or privately self-hosted. It is not merely a generic CRUD endpoint.

- Sync operations authenticate the actor and authorize every affected resource.
- The server validates scope and ownership independently of client-supplied IDs.
- Data updates should be atomic at an agreed unit of work; partial failure semantics must be explicit.
- Do not assume that client timestamps, object versions, or last-write-wins conflict resolution are trustworthy or adequate until the sync protocol is designed.
- Decide offline change representation, versioning, conflict detection/resolution, deletion semantics, and idempotency before implementing sync behavior.
- Do not introduce event buses, distributed queues, change-data-capture, or WebSockets merely as placeholders for possible future synchronization needs.

Restling Server maintains consistent REST API contracts across its supported deployment environments.

Publishing a REST API specification may allow independent third-party server implementations. Such implementations remain independently maintained and are not required to share Restling Server's internal architecture or persistence model. Detailed interoperability and synchronization contracts will be specified when the relevant capabilities are implemented.

## 12. Error handling and observability

- Application code exposes meaningful outcomes or raises specific application exceptions where useful.
- HTTP boundary code maps those outcomes to consistent status codes and sanitized response bodies.
- Never expose SQL queries, driver errors, tracebacks, password hashes, access tokens, or environment secrets to API clients.
- Log diagnostic context with stable request correlation when implemented, but never log sensitive payloads by default.
- Provide suitable health/readiness endpoints and metrics only as required by the deployment; avoid committing to a monitoring platform in this document.

## 13. Testing architecture

- **Unit tests** target cohesive business behavior and invariants with minimal infrastructure.
- **API tests** exercise request validation, response contracts, authentication, and authorization through FastAPI.
- **PostgreSQL integration tests** exercise SQLAlchemy persistence, transaction rollback, constraints, query behavior, and important Alembic migrations.
- Use real internal concrete collaborators when practical. Mock genuine external systems or infrastructure boundaries; never reshape production code solely for a mocking library.
- Keep tests deterministic, isolated, and independent of execution order. A SQLite substitute does not validate PostgreSQL-specific behavior.
- Use pytest, Pyright, Ruff, and uv checks as defined in `CODING_STANDARDS.md`.

## 14. Delivery and deployment boundaries

Restling Server supports centrally hosted and privately self-hosted deployments. Both use the same feature-oriented modular monolith, FastAPI application, PostgreSQL database, and REST API contracts.

Deployment location does not change server-side identity, authentication, authorization, or resource ownership semantics.

Private self-hosted installations must support operation without SMTP. When email delivery is unavailable, authorized system administrators can use the agreed manual invitation and password-recovery workflows.

The first system administrator is provisioned through a secure, server-side interactive CLI bootstrap. Public self-registration
and web-based administrator bootstrap are not part of RS-003.

Configuration is deployment-specific, with secrets supplied outside source control. Production deployments require secure transport, validated security configuration, and trusted public URLs for credential-bearing links.

Database migrations run as controlled deployment steps before application code depending on those migrations is activated.

Authentication and session state must survive ordinary application restarts. Scheduled authentication-data cleanup is performed through a dedicated CLI operation invoked by an external scheduler.

The architecture does not require microservices, message brokers, Redis, a particular hosting provider, or a particular container orchestration system. Deployment topology, worker counts, connection pool sizing, and monitoring infrastructure remain operational decisions.

Restling Desktop's local SQLite mode is an independent implementation and is not a deployment mode of Restling Server. It shares resource concepts and semantics where applicable, without inheriting server authentication and account-management machinery.

## 15. Incremental implementation sequence

1. **Infrastructure and quality tooling — Implemented.** Establish Python/FastAPI packaging, configuration, database integration, migration setup, and quality tooling.
2. **User management and authentication — Development acceptance.** Approved RS-003 remediation, automated regression validation and scoped local operational smoke testing are complete. Continue comprehensive API validation and initial frontend integration; track remaining operational and deployment-specific verification in `OPERATIONAL_VALIDATION.md`.
3. **Users-feature architectural refinement — Deferred.** Improve internal application cohesion and external adapter responsibility boundaries as agreed under DW-003.
4. Define authorization rules and resource ownership before implementing protected project/collection access.
5. Implement projects and collections incrementally after their relationships and API contracts are agreed.
6. Specify environment scope, resolution order, ownership, and secret handling before persistence/API design.
7. Define synchronization APIs and conflict semantics before implementing synchronization.

Each increment adds only the packages and abstractions it needs, tests the relevant boundaries, and preserves the preceding contracts unless a deliberate design change is approved.

Deferred implementation is tracked in [`DEFERRED_WORK.md`](DEFERRED_WORK.md).

Operational acceptance procedures are defined in [`OPERATIONAL_VALIDATION.md`](OPERATIONAL_VALIDATION.md).

## 16. Open decisions and change control

The initial architecture baseline predates the detailed RS-003 design and implementation.

Identity verification, password policy and hashing, authentication credentials, session management, account recovery, account lifecycle management, security auditing, and authentication-data retention have since been designed and implemented within the users feature.

Implemented decisions must remain consistent with the governing documents and the authoritative user-management subsystem design.

### Established decisions

- Feature-oriented modular monolith.
- Synchronous SQLAlchemy and PostgreSQL.
- Application-owned transaction boundaries.
- UUIDv7 identifiers for persisted application entities.
- Email-based account identity.
- Argon2id password hashing.
- Opaque access and refresh credentials.
- Refresh-token rotation and replay detection.
- Administrator-controlled account provisioning.
- SMTP-enabled and administrator-assisted manual account workflows.
- Persistent authentication state.
- Historical security audit records with independent retention.
- External scheduling of authentication-data maintenance.
- Cohesive application modules without additional architectural layers.

Significant engineering decisions and their rationale are recorded in [`ARCHITECTURE_DECISION_RECORD.md`](ARCHITECTURE_DECISION_RECORD.md).

### Remaining architectural and design decisions

- Project-role capability mappings and resource-scoped authorization.
- Project ownership cardinality and ownership-transfer rules.
- Project membership and invitation lifecycle.
- Project, collection, and environment data relationships.
- Personal and shared resource visibility.
- Environment-variable scope, precedence, resolution, and secret handling.
- Synchronization payloads, versioning, conflict handling, offline semantics, deletion semantics, and idempotency.
- Future API contracts, pagination, and compatibility requirements.
- Deployment topology, worker count, connection pool sizing, and monitoring infrastructure.

### Deferred implementation

Explicitly deferred functionality and architectural refinement are tracked in [`DEFERRED_WORK.md`](DEFERRED_WORK.md).

An agreed decision may remain unimplemented. Documentation must distinguish accepted architectural direction from current implementation behaviour.

### Change control

This architecture is a living baseline. As implementation reveals concrete requirements, update the relevant decision and documentation deliberately; do not preserve a design merely because it was written first. Avoid speculative redesign.

Before changing documented module responsibilities, directory ownership, API contracts, or dependency direction, record:

- Why the change is needed.
- Which repository paths it affects.
- The architectural consequences.
- The smallest compatible change.

Update this document alongside the implementation when an architectural decision actually changes.

Record significant new architectural decisions in `ARCHITECTURE_DECISION_RECORD.md`.

Operational validation requirements and outstanding verification activities are maintained in `OPERATIONAL_VALIDATION.md`.

---

**Initial implementation principle:** Build a simple, well-separated, synchronous modular monolith for the capabilities Restling Server needs now. Revisit the architecture on evidence, not speculation.
