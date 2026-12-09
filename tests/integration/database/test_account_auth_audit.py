"""PostgreSQL integration coverage for account and password-login audits."""

from collections.abc import Generator
from contextlib import contextmanager
from uuid import UUID

import pytest
from sqlalchemy import Connection, Engine, event, select
from sqlalchemy.orm import Mapper, Session

from restling_server.users.models import (
    AccessToken,
    AuditLog,
    LoginSession,
    OneTimeToken,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.service import (
    AdministratorAlreadyInitializedError,
    InvalidActivationTokenError,
    InvalidCredentialsError,
    LoginResult,
    PasswordResetRequiredError,
    SessionRecoveryResult,
    UserAlreadyExistsError,
    UserCreationNotAllowedError,
    activate_user,
    bootstrap_administrator,
    create_user,
    issue_activation_token,
    login_user,
)
from restling_server.users.tokens import hash_token

PASSWORD = "A secure audit test passphrase #8472"
EMAIL = "audit-user@example.com"


def bootstrap(session: Session) -> UUID:
    administrator = bootstrap_administrator(
        session,
        email="audit-admin@example.com",
        display_name="Audit Administrator",
        password=PASSWORD,
    )
    with session.begin():
        return administrator.id


def provision(session: Session, administrator_id: UUID) -> UUID:
    user = create_user(
        session,
        actor_id=administrator_id,
        email=EMAIL,
        display_name="Audit User",
    )
    with session.begin():
        return user.id


def login(
    session: Session,
    *,
    email: str = EMAIL,
    password: str = PASSWORD,
) -> LoginResult | SessionRecoveryResult:
    return login_user(
        session,
        email=email,
        password=password,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
        session_recovery_expiry_minutes=5,
    )


def seed_user(
    session: Session,
    *,
    status: str = "active",
    reset_required: bool = False,
) -> UUID:
    with session.begin():
        user = User(
            email=EMAIL,
            normalized_email=EMAIL,
            display_name="Audit Login User",
            status=status,
            system_role="user",
            password_hash=None if status == "pending" else hash_password(PASSWORD),
            password_reset_required=reset_required,
        )
        session.add(user)
        session.flush()
        user_id = user.id
    return user_id


def assert_audit(
    audit: AuditLog,
    *,
    action: str,
    actor: UUID | None,
    target: UUID | None,
    metadata: dict[str, str | int],
) -> None:
    assert audit.action == action
    assert audit.actor_user_id == actor
    assert audit.target_user_id == target
    assert audit.event_metadata == metadata
    assert audit.created_at is not None


@contextmanager
def reject_audit(action: str) -> Generator[None]:
    """Fail after the selected audit INSERT has reached PostgreSQL."""

    def reject(
        _mapper: Mapper[AuditLog],
        _connection: Connection,
        target: AuditLog,
    ) -> None:
        if target.action == action:
            raise RuntimeError("Simulated audit persistence failure")

    event.listen(AuditLog, "after_insert", reject)
    try:
        yield
    finally:
        event.remove(AuditLog, "after_insert", reject)


def test_account_creation_and_activation_audit(db_session: Session) -> None:
    administrator_id = bootstrap(db_session)
    user_id = provision(db_session, administrator_id)
    token, _ = issue_activation_token(
        db_session, actor_id=administrator_id, user_id=user_id, expiry_hours=24
    )
    activate_user(db_session, token=token, password=PASSWORD)

    with pytest.raises(AdministratorAlreadyInitializedError):
        bootstrap(db_session)
    with pytest.raises(UserAlreadyExistsError):
        provision(db_session, administrator_id)
    with pytest.raises(UserCreationNotAllowedError):
        provision(db_session, user_id)
    with pytest.raises(InvalidActivationTokenError):
        activate_user(db_session, token=token, password=PASSWORD)

    assert not db_session.in_transaction()
    with db_session.begin():
        audits = db_session.scalars(select(AuditLog)).all()
        assert len(audits) == 3
        by_target = {(audit.action, audit.target_user_id): audit for audit in audits}
        assert_audit(
            by_target[("user.created", administrator_id)],
            action="user.created",
            actor=None,
            target=administrator_id,
            metadata={"source": "bootstrap"},
        )
        assert_audit(
            by_target[("user.created", user_id)],
            action="user.created",
            actor=administrator_id,
            target=user_id,
            metadata={"source": "administrator"},
        )
        assert_audit(
            by_target[("user.activated", user_id)],
            action="user.activated",
            actor=user_id,
            target=user_id,
            metadata={},
        )


def test_bootstrap_rolls_back_on_audit_failure(db_session: Session) -> None:
    with (
        reject_audit("user.created"),
        pytest.raises(RuntimeError, match="Simulated audit persistence failure"),
    ):
        bootstrap(db_session)
    assert not db_session.in_transaction()
    with db_session.begin():
        assert db_session.scalars(select(User)).all() == []
        assert db_session.scalars(select(AuditLog)).all() == []
    bootstrap(db_session)


def test_creation_rolls_back_on_audit_failure(db_session: Session) -> None:
    administrator_id = bootstrap(db_session)
    with (
        reject_audit("user.created"),
        pytest.raises(RuntimeError, match="Simulated audit persistence failure"),
    ):
        provision(db_session, administrator_id)
    assert not db_session.in_transaction()
    with db_session.begin():
        assert db_session.scalar(select(User).where(User.email == EMAIL)) is None
        audits = db_session.scalars(select(AuditLog)).all()
        assert len(audits) == 1
        assert audits[0].target_user_id == administrator_id
    provision(db_session, administrator_id)


def test_invitation_reissue_rolls_back_on_audit_failure(
    db_session: Session,
) -> None:
    """Audit persistence failure must roll back invitation replacement."""
    administrator_id = bootstrap(db_session)
    user_id = provision(db_session, administrator_id)

    original_token, original_expiry = issue_activation_token(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
        expiry_hours=24,
    )

    with (
        reject_audit("user.invitation.reissued"),
        pytest.raises(
            RuntimeError,
            match="Simulated audit persistence failure",
        ),
    ):
        issue_activation_token(
            db_session,
            actor_id=administrator_id,
            user_id=user_id,
            expiry_hours=24,
            is_reissue=True,
        )

    assert not db_session.in_transaction()

    # Verify that the original invitation remains unchanged.
    with db_session.begin():
        tokens = db_session.scalars(
            select(OneTimeToken).where(
                OneTimeToken.user_id == user_id,
                OneTimeToken.purpose == "account_activation",
            )
        ).all()

        assert len(tokens) == 1

        stored_token = tokens[0]

        assert stored_token.token_hash == hash_token(original_token)
        assert stored_token.expires_at == original_expiry
        assert stored_token.revoked_at is None
        assert stored_token.consumed_at is None

        audits = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.invitation.reissued",
            )
        ).all()

        assert audits == []

    # Verify that the operation can succeed after the failure is removed.
    replacement_token, _ = issue_activation_token(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
        expiry_hours=24,
        is_reissue=True,
    )

    assert replacement_token != original_token
    assert not db_session.in_transaction()

    with db_session.begin():
        tokens = db_session.scalars(
            select(OneTimeToken).where(
                OneTimeToken.user_id == user_id,
                OneTimeToken.purpose == "account_activation",
            )
        ).all()

        assert len(tokens) == 2

        original = next(
            token for token in tokens if token.token_hash == hash_token(original_token)
        )

        replacement = next(
            token
            for token in tokens
            if token.token_hash == hash_token(replacement_token)
        )

        assert original.revoked_at is not None
        assert original.consumed_at is None
        assert replacement.revoked_at is None
        assert replacement.consumed_at is None

        audits = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.invitation.reissued",
            )
        ).all()

        assert len(audits) == 1

        assert_audit(
            audits[0],
            action="user.invitation.reissued",
            actor=administrator_id,
            target=user_id,
            metadata={"revoked_count": 1},
        )


def test_activation_rolls_back_on_audit_failure(db_session: Session) -> None:
    administrator_id = bootstrap(db_session)
    user_id = provision(db_session, administrator_id)
    token, _ = issue_activation_token(
        db_session, actor_id=administrator_id, user_id=user_id, expiry_hours=24
    )
    with (
        reject_audit("user.activated"),
        pytest.raises(RuntimeError, match="Simulated audit persistence failure"),
    ):
        activate_user(db_session, token=token, password=PASSWORD)
    assert not db_session.in_transaction()
    with db_session.begin():
        user = db_session.get(User, user_id)
        assert user is not None
        assert user.status == "pending"
        assert user.password_hash is None
        assert user.activated_at is None
        stored = db_session.scalar(
            select(OneTimeToken).where(OneTimeToken.token_hash == hash_token(token))
        )
        assert stored is not None
        assert stored.consumed_at is None
        assert stored.revoked_at is None
        audits = db_session.scalars(
            select(AuditLog).where(AuditLog.action == "user.activated")
        ).all()
        assert audits == []
    activate_user(db_session, token=token, password=PASSWORD)


@pytest.mark.parametrize(
    ("status", "reset_required", "attempted_email", "password", "known", "restricted"),
    [
        ("active", False, EMAIL, "wrong-password", True, False),
        ("pending", False, EMAIL, PASSWORD, True, False),
        ("suspended", False, EMAIL, PASSWORD, True, False),
        ("active", False, "unknown@example.com", PASSWORD, False, False),
        ("active", False, "malformed", PASSWORD, False, False),
        ("active", True, EMAIL, "wrong-password", True, False),
        ("active", True, EMAIL, PASSWORD, True, True),
    ],
)
def test_rejected_login_audit(
    db_session: Session,
    status: str,
    reset_required: bool,
    attempted_email: str,
    password: str,
    known: bool,
    restricted: bool,
) -> None:
    user_id = seed_user(db_session, status=status, reset_required=reset_required)
    expected_error = (
        PasswordResetRequiredError if restricted else InvalidCredentialsError
    )
    with pytest.raises(expected_error):
        login(db_session, email=attempted_email, password=password)
    assert not db_session.in_transaction()
    with db_session.begin():
        audits = db_session.scalars(select(AuditLog)).all()
        assert len(audits) == 1
        assert_audit(
            audits[0],
            action=(
                "user.login.password_reset_required"
                if restricted
                else "user.login.failed"
            ),
            actor=user_id if restricted else None,
            target=user_id if known else None,
            metadata={} if restricted else {"reason": "invalid_credentials"},
        )
        assert db_session.scalars(select(LoginSession)).all() == []
        assert db_session.scalars(select(AccessToken)).all() == []
        assert db_session.scalars(select(SessionRecoveryToken)).all() == []


def test_success_and_session_limit_audits(db_session: Session) -> None:
    user_id = seed_user(db_session)
    first = login(db_session)
    second = login(db_session)
    recovery = login(db_session)
    assert isinstance(first, LoginResult)
    assert isinstance(second, LoginResult)
    assert isinstance(recovery, SessionRecoveryResult)
    with db_session.begin():
        audits = db_session.scalars(select(AuditLog)).all()
        successes = [
            audit for audit in audits if audit.action == "user.login.succeeded"
        ]
        restrictions = [
            audit
            for audit in audits
            if audit.action == "user.login.session_limit_reached"
        ]
        assert len(audits) == 3
        assert len(successes) == 2
        assert len(restrictions) == 1
        for result in (first, second):
            matching = [
                audit
                for audit in successes
                if audit.event_metadata == {"session_id": str(result.session_id)}
            ]
            assert len(matching) == 1
            assert_audit(
                matching[0],
                action="user.login.succeeded",
                actor=user_id,
                target=user_id,
                metadata={"session_id": str(result.session_id)},
            )
        assert_audit(
            restrictions[0],
            action="user.login.session_limit_reached",
            actor=user_id,
            target=user_id,
            metadata={"active_session_count": 2, "max_active_sessions": 2},
        )
        assert len(db_session.scalars(select(LoginSession)).all()) == 2
        assert len(db_session.scalars(select(AccessToken)).all()) == 2
        stored = db_session.scalars(select(SessionRecoveryToken)).all()
        assert len(stored) == 1
        assert stored[0].token_hash == hash_token(recovery.token)


@pytest.mark.parametrize("at_limit", [False, True])
def test_login_credential_issuance_rolls_back_on_audit_failure(
    db_session: Session, at_limit: bool
) -> None:
    seed_user(db_session)
    if at_limit:
        login(db_session)
        login(db_session)
    action = "user.login.session_limit_reached" if at_limit else "user.login.succeeded"
    with (
        reject_audit(action),
        pytest.raises(RuntimeError, match="Simulated audit persistence failure"),
    ):
        login(db_session)
    assert not db_session.in_transaction()
    with db_session.begin():
        expected = 2 if at_limit else 0
        assert len(db_session.scalars(select(LoginSession)).all()) == expected
        assert len(db_session.scalars(select(AccessToken)).all()) == expected
        assert len(db_session.scalars(select(AuditLog)).all()) == expected
        assert db_session.scalars(select(SessionRecoveryToken)).all() == []
    result = login(db_session)
    assert isinstance(result, SessionRecoveryResult if at_limit else LoginResult)


@pytest.mark.parametrize("restricted", [False, True])
def test_rejected_login_audit_failure_propagates(
    db_session: Session, restricted: bool
) -> None:
    seed_user(db_session, reset_required=restricted)
    action = "user.login.password_reset_required" if restricted else "user.login.failed"
    password = PASSWORD if restricted else "wrong-password"
    with (
        reject_audit(action),
        pytest.raises(RuntimeError, match="Simulated audit persistence failure"),
    ):
        login(db_session, password=password)
    assert not db_session.in_transaction()
    with db_session.begin():
        assert db_session.scalars(select(AuditLog)).all() == []
        assert db_session.scalars(select(LoginSession)).all() == []
        assert db_session.scalars(select(AccessToken)).all() == []
        assert db_session.scalars(select(SessionRecoveryToken)).all() == []
    expected_error = (
        PasswordResetRequiredError if restricted else InvalidCredentialsError
    )
    with pytest.raises(expected_error):
        login(db_session, password=password)
    with db_session.begin():
        assert len(db_session.scalars(select(AuditLog)).all()) == 1


def test_failed_login_audit_commits_independently(test_engine: Engine) -> None:
    with Session(test_engine) as session:
        user_id = seed_user(session)
        for _ in range(2):
            with pytest.raises(InvalidCredentialsError):
                login(session, password="incorrect-password")
            assert not session.in_transaction()

    with Session(test_engine) as session:
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 2
        assert audits[0].id != audits[1].id
        for audit in audits:
            assert_audit(
                audit,
                action="user.login.failed",
                actor=None,
                target=user_id,
                metadata={"reason": "invalid_credentials"},
            )
