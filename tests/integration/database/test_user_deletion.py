"""PostgreSQL integration tests for permanent account deletion."""

from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, tzinfo
from queue import Queue
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import UUID

import pytest
from sqlalchemy import Engine, delete, event, or_, select, text
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users import service as user_service
from restling_server.users.models import (
    AccessToken,
    AuditLog,
    EmailChangeDeliveryAttempt,
    LoginSession,
    OneTimeToken,
    PasswordResetAttempt,
    RefreshTokenHistory,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.service import (
    InvalidActivationTokenError,
    InvalidCredentialsError,
    InvalidEmailChangeTokenError,
    InvalidPasswordResetTokenError,
    InvalidSessionRecoveryTokenError,
    LastAdministratorError,
    LoginResult,
    SessionRecoveryResult,
    UserDeletionNotAllowedError,
    UserNotFoundError,
    UserSuspensionNotAllowedError,
    activate_user,
    authenticate_access_token,
    complete_session_recovery,
    create_user,
    delete_user,
    issue_activation_token,
    login_user,
    refresh_session,
    reset_user_password,
    suspend_user,
    verify_email_change,
)
from restling_server.users.tokens import generate_token, hash_token


@pytest.fixture
def deletion_accounts(
    test_engine: Engine,
) -> Iterator[tuple[UUID, UUID]]:
    """Create an administrator and an ordinary active user."""
    administrator_id = uuid7()
    user_id = uuid7()

    user_ids = [administrator_id, user_id]

    admin_email = f"deletion-admin-{administrator_id.hex}@example.com"
    user_email = f"deletion-user-{user_id.hex}@example.com"

    try:
        with Session(test_engine) as session:
            with session.begin():
                administrator = User(
                    id=administrator_id,
                    email=admin_email,
                    normalized_email=admin_email,
                    display_name="Administrator",
                    status="active",
                    system_role="administrator",
                    password_hash="test-password-hash",
                )

                user = User(
                    id=user_id,
                    email=user_email,
                    normalized_email=user_email,
                    display_name="Ordinary User",
                    status="active",
                    system_role="user",
                    password_hash="test-password-hash",
                )

                session.add_all([administrator, user])

        yield administrator_id, user_id

    finally:
        with test_engine.begin() as connection:
            connection.execute(
                delete(OneTimeToken).where(OneTimeToken.user_id.in_(user_ids))
            )

            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(user_ids)
                )
            )

            connection.execute(
                delete(EmailChangeDeliveryAttempt).where(
                    EmailChangeDeliveryAttempt.user_id.in_(user_ids)
                )
            )

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )

            connection.execute(
                delete(AuditLog).where(
                    or_(
                        AuditLog.actor_user_id.in_(user_ids),
                        AuditLog.target_user_id.in_(user_ids),
                    )
                )
            )

            connection.execute(delete(User).where(User.id.in_(user_ids)))


def _create_access_credential(
    test_engine: Engine,
    *,
    user_id: UUID,
) -> str:
    """Create a persisted login session and access credential."""
    now = datetime.now(UTC)
    raw_access_token = generate_token()
    raw_refresh_token = generate_token()

    with Session(test_engine) as session:
        with session.begin():
            login_session = LoginSession(
                user_id=user_id,
                refresh_token_hash=hash_token(raw_refresh_token),
                created_at=now,
                expires_at=now + timedelta(days=7),
            )

            session.add(login_session)
            session.flush()

            session.add(
                AccessToken(
                    session_id=login_session.id,
                    token_hash=hash_token(raw_access_token),
                    created_at=now,
                    expires_at=now + timedelta(minutes=15),
                )
            )

    return raw_access_token


def _create_dependent_records(
    test_engine: Engine,
    *,
    user_id: UUID,
) -> tuple[list[UUID], str, str]:
    """Create active and historical authentication records."""
    now = datetime.now(UTC)

    raw_access_token = generate_token()
    raw_refresh_token = generate_token()

    active_session_id = uuid7()
    revoked_session_id = uuid7()
    expired_session_id = uuid7()

    session_ids: list[UUID] = [
        active_session_id,
        revoked_session_id,
        expired_session_id,
    ]

    with Session(test_engine) as session:
        with session.begin():
            session.add_all(
                [
                    LoginSession(
                        id=active_session_id,
                        user_id=user_id,
                        refresh_token_hash=hash_token(raw_refresh_token),
                        created_at=now,
                        expires_at=now + timedelta(days=7),
                    ),
                    LoginSession(
                        id=revoked_session_id,
                        user_id=user_id,
                        refresh_token_hash=None,
                        created_at=now - timedelta(days=1),
                        expires_at=now + timedelta(days=6),
                        revoked_at=now,
                        revocation_reason="logout",
                    ),
                    LoginSession(
                        id=expired_session_id,
                        user_id=user_id,
                        refresh_token_hash=hash_token(generate_token()),
                        created_at=now - timedelta(days=8),
                        expires_at=now - timedelta(days=1),
                    ),
                ]
            )

            session.flush()

            for session_id in session_ids:
                if session_id == active_session_id:
                    token = raw_access_token
                else:
                    token = generate_token()

                session.add(
                    AccessToken(
                        session_id=session_id,
                        token_hash=hash_token(token),
                        created_at=now,
                        expires_at=now + timedelta(minutes=15),
                    )
                )

                session.add(
                    RefreshTokenHistory(
                        session_id=session_id,
                        token_hash=hash_token(generate_token()),
                        used_at=now,
                    )
                )

            session.add_all(
                [
                    OneTimeToken(
                        user_id=user_id,
                        purpose="account_activation",
                        token_hash=hash_token(generate_token()),
                        created_at=now - timedelta(hours=1),
                        expires_at=now + timedelta(hours=23),
                        consumed_at=now,
                    ),
                    OneTimeToken(
                        user_id=user_id,
                        purpose="password_reset",
                        token_hash=hash_token(generate_token()),
                        created_at=now,
                        expires_at=now + timedelta(minutes=30),
                    ),
                    OneTimeToken(
                        user_id=user_id,
                        purpose="email_change",
                        token_hash=hash_token(generate_token()),
                        pending_email=(f"changed-{user_id.hex}@example.com"),
                        created_at=now,
                        expires_at=now + timedelta(hours=24),
                    ),
                    SessionRecoveryToken(
                        user_id=user_id,
                        token_hash=hash_token(generate_token()),
                        created_at=now,
                        expires_at=now + timedelta(minutes=5),
                    ),
                    SessionRecoveryToken(
                        user_id=user_id,
                        token_hash=hash_token(generate_token()),
                        created_at=now - timedelta(minutes=2),
                        expires_at=now + timedelta(minutes=3),
                        revoked_at=now,
                    ),
                    EmailChangeDeliveryAttempt(
                        user_id=user_id,
                        created_at=now,
                    ),
                ]
            )

    return session_ids, raw_access_token, raw_refresh_token


def _assert_dependent_record_counts(
    session: Session,
    *,
    user_id: UUID,
    session_ids: list[UUID],
    deleted: bool,
) -> None:
    """Verify all dependent authentication records."""
    login_sessions = session.scalars(
        select(LoginSession).where(
            LoginSession.user_id == user_id,
        )
    ).all()

    access_tokens = session.scalars(
        select(AccessToken).where(
            AccessToken.session_id.in_(session_ids),
        )
    ).all()

    refresh_history = session.scalars(
        select(RefreshTokenHistory).where(
            RefreshTokenHistory.session_id.in_(session_ids),
        )
    ).all()

    one_time_tokens = session.scalars(
        select(OneTimeToken).where(
            OneTimeToken.user_id == user_id,
        )
    ).all()

    recovery_tokens = session.scalars(
        select(SessionRecoveryToken).where(
            SessionRecoveryToken.user_id == user_id,
        )
    ).all()

    delivery_attempts = session.scalars(
        select(EmailChangeDeliveryAttempt).where(
            EmailChangeDeliveryAttempt.user_id == user_id,
        )
    ).all()

    if deleted:
        assert login_sessions == []
        assert access_tokens == []
        assert refresh_history == []
        assert one_time_tokens == []
        assert recovery_tokens == []
        assert delivery_attempts == []
    else:
        assert len(login_sessions) == 3
        assert len(access_tokens) == 3
        assert len(refresh_history) == 3
        assert len(one_time_tokens) == 3
        assert len(recovery_tokens) == 2
        assert len(delivery_attempts) == 1


def _assert_denied_deletion_audit(
    session: Session,
    *,
    actor_id: UUID,
    user_id: UUID,
    reason: str,
) -> None:
    """Verify exactly one durable denial with only the agreed metadata."""
    events = session.scalars(
        select(AuditLog).where(AuditLog.action == "user.deletion.denied")
    ).all()

    assert len(events) == 1
    assert events[0].actor_user_id == actor_id
    assert events[0].target_user_id == user_id
    assert events[0].event_metadata == {"reason": reason}


def _wait_for_database_block(
    test_engine: Engine,
    *,
    blocker_pid: int,
    worker_pid: int,
) -> None:
    """Verify that PostgreSQL is blocking the competing transaction."""
    deadline = monotonic() + 10

    with test_engine.connect() as connection:
        while True:
            blocked = connection.scalar(
                text("SELECT :blocker_pid = ANY(pg_blocking_pids(:worker_pid))"),
                {
                    "blocker_pid": blocker_pid,
                    "worker_pid": worker_pid,
                },
            )

            if blocked is True:
                return

            if monotonic() >= deadline:
                pytest.fail("The competing transaction did not wait for the lock.")

            sleep(0.01)


@pytest.mark.parametrize(
    "status",
    ["pending", "active", "suspended"],
)
@pytest.mark.parametrize(
    "system_role",
    ["user", "administrator"],
)
def test_administrator_can_delete_account(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    status: str,
    system_role: str,
) -> None:
    """Administrators can delete accounts in every supported state."""
    administrator_id, user_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = status
            user.system_role = system_role

            if status == "pending":
                user.password_hash = None

    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=access_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None
        assert session.get(User, administrator_id) is not None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id
        assert audit_events[0].target_user_id == user_id
        assert audit_events[0].event_metadata == {}

        authenticated_user = authenticate_access_token(
            session,
            access_token=access_token,
        )

        assert authenticated_user.id == administrator_id

        assert (
            session.scalar(
                select(AuditLog).where(AuditLog.action == "user.deletion.denied")
            )
            is None
        )


def test_ordinary_user_cannot_delete_account(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Ordinary users cannot perform administrative deletion."""
    administrator_id, user_id = deletion_accounts

    access_token = _create_access_credential(
        test_engine,
        user_id=user_id,
    )

    with Session(test_engine) as session:
        with pytest.raises(UserDeletionNotAllowedError):
            delete_user(
                session,
                access_token=access_token,
                user_id=administrator_id,
            )

    with Session(test_engine) as session:
        assert session.get(User, administrator_id) is not None
        assert session.get(User, user_id) is not None

        audit_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.deleted",
            )
        )

        assert audit_event is None

        _assert_denied_deletion_audit(
            session,
            actor_id=user_id,
            user_id=administrator_id,
            reason="forbidden",
        )


@pytest.mark.parametrize(
    "access_token",
    ["", "invalid-access-token"],
)
def test_deletion_requires_valid_access_credential(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    access_token: str,
) -> None:
    """An invalid credential cannot authorize account deletion."""
    _, user_id = deletion_accounts

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            delete_user(
                session,
                access_token=access_token,
                user_id=user_id,
            )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is not None

        assert (
            session.scalar(
                select(AuditLog).where(
                    AuditLog.action.in_(["user.deleted", "user.deletion.denied"])
                )
            )
            is None
        )


def test_administrator_cannot_delete_unknown_account(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Deletion of an unknown account must report its absence."""
    administrator_id, _ = deletion_accounts
    unknown_id = uuid7()

    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        with pytest.raises(UserNotFoundError):
            delete_user(
                session,
                access_token=access_token,
                user_id=unknown_id,
            )

    with Session(test_engine) as session:
        assert session.get(User, unknown_id) is None
        assert session.get(User, administrator_id) is not None
        _assert_denied_deletion_audit(
            session,
            actor_id=administrator_id,
            user_id=unknown_id,
            reason="user_not_found",
        )
        assert (
            session.scalar(select(AuditLog).where(AuditLog.action == "user.deleted"))
            is None
        )


@pytest.mark.parametrize(
    ("other_account_status", "other_account_role", "reset_required"),
    [
        ("pending", "administrator", False),
        ("active", "user", False),
        ("suspended", "administrator", False),
        ("active", "administrator", True),
    ],
)
def test_last_eligible_administrator_cannot_be_deleted(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    other_account_status: str,
    other_account_role: str,
    reset_required: bool,
) -> None:
    """Only other authentication-eligible administrators satisfy the safeguard."""
    administrator_id, user_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = other_account_status
            user.system_role = other_account_role
            user.password_reset_required = reset_required

            if other_account_status == "pending":
                user.password_hash = None

    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        with pytest.raises(LastAdministratorError):
            delete_user(
                session,
                access_token=access_token,
                user_id=administrator_id,
            )

    with Session(test_engine) as session:
        administrator = session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.system_role == "administrator"

        audit_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.deleted",
            )
        )

        assert audit_event is None

        authenticated_user = authenticate_access_token(
            session,
            access_token=access_token,
        )

        assert authenticated_user.id == administrator_id

        _assert_denied_deletion_audit(
            session,
            actor_id=administrator_id,
            user_id=administrator_id,
            reason="last_administrator",
        )


def test_administrator_can_delete_own_account(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Self-deletion is allowed when another active admin remains."""
    administrator_id, user_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(User, user_id)

            assert second_administrator is not None

            second_administrator.system_role = "administrator"

    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=access_token,
            user_id=administrator_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, administrator_id) is None

        remaining_administrator = session.get(User, user_id)

        assert remaining_administrator is not None
        assert remaining_administrator.status == "active"
        assert remaining_administrator.system_role == "administrator"

        audit_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.deleted",
            )
        )

        assert audit_event is not None
        assert audit_event.actor_user_id == administrator_id

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=access_token,
            )


def test_administrator_requiring_password_reset_can_be_deleted(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Deleting an already restricted administrator preserves eligibility."""
    administrator_id, user_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(User, user_id)

            assert second_administrator is not None

            second_administrator.system_role = "administrator"
            second_administrator.password_reset_required = True

    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=access_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        administrator = session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.system_role == "administrator"
        assert administrator.password_reset_required is False

        authenticated_user = authenticate_access_token(
            session,
            access_token=access_token,
        )

        assert authenticated_user.id == administrator_id


def test_deletion_removes_all_dependent_authentication_records(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Deletion must remove active and historical authentication data."""
    administrator_id, user_id = deletion_accounts

    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    session_ids, access_token, refresh_token = _create_dependent_records(
        test_engine,
        user_id=user_id,
    )

    # Verify that dependent records exist before deletion.
    with Session(test_engine) as session:
        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=False,
        )

        authenticated_user = authenticate_access_token(
            session,
            access_token=access_token,
        )

        assert authenticated_user.id == user_id

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=administrator_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=True,
        )

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=access_token,
            )

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            refresh_session(
                session,
                refresh_token=refresh_token,
                access_token_expiry_minutes=15,
            )


def test_deletion_preserves_unrelated_authentication_records(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Deleting one user must not remove another user's records."""
    administrator_id, user_id = deletion_accounts

    administrator_session_ids, administrator_token, _ = _create_dependent_records(
        test_engine,
        user_id=administrator_id,
    )

    target_session_ids, _, _ = _create_dependent_records(
        test_engine,
        user_id=user_id,
    )

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=administrator_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None
        assert session.get(User, administrator_id) is not None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=target_session_ids,
            deleted=True,
        )

        _assert_dependent_record_counts(
            session,
            user_id=administrator_id,
            session_ids=administrator_session_ids,
            deleted=False,
        )

        authenticated_user = authenticate_access_token(
            session,
            access_token=administrator_token,
        )

        assert authenticated_user.id == administrator_id


def test_deletion_preserves_historical_audit_records(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Audit history must survive permanent account deletion."""
    administrator_id, user_id = deletion_accounts

    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    creation_event_id = uuid7()
    profile_event_id = uuid7()

    with Session(test_engine) as session:
        with session.begin():
            session.add_all(
                [
                    AuditLog(
                        id=creation_event_id,
                        actor_user_id=administrator_id,
                        target_user_id=user_id,
                        action="user.created",
                    ),
                    AuditLog(
                        id=profile_event_id,
                        actor_user_id=user_id,
                        target_user_id=user_id,
                        action="user.profile_updated",
                        event_metadata={
                            "changed_fields": ["display_name"],
                        },
                    ),
                ]
            )

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=administrator_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        creation_event = session.get(
            AuditLog,
            creation_event_id,
        )

        profile_event = session.get(
            AuditLog,
            profile_event_id,
        )

        assert creation_event is not None
        assert creation_event.actor_user_id == administrator_id
        assert creation_event.target_user_id == user_id
        assert creation_event.action == "user.created"

        assert profile_event is not None
        assert profile_event.actor_user_id == user_id
        assert profile_event.target_user_id == user_id
        assert profile_event.action == "user.profile_updated"
        assert profile_event.event_metadata == {
            "changed_fields": ["display_name"],
        }

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(deletion_events) == 1
        assert deletion_events[0].actor_user_id == administrator_id


def test_deletion_preserves_password_reset_attempt_records(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Account deletion must not erase independent abuse controls."""
    administrator_id, user_id = deletion_accounts

    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    attempt_id = uuid7()

    try:
        with Session(test_engine) as session:
            with session.begin():
                user = session.get(User, user_id)

                assert user is not None

                email_key = hash_token(user.normalized_email)

                session.add(
                    PasswordResetAttempt(
                        id=attempt_id,
                        email_key=email_key,
                        source_ip="192.0.2.10",
                    )
                )

        with Session(test_engine) as session:
            delete_user(
                session,
                access_token=administrator_token,
                user_id=user_id,
            )

        with Session(test_engine) as session:
            assert session.get(User, user_id) is None

            attempt = session.get(
                PasswordResetAttempt,
                attempt_id,
            )

            assert attempt is not None
            assert attempt.email_key == email_key
            assert attempt.source_ip == "192.0.2.10"

    finally:
        with test_engine.begin() as connection:
            connection.execute(
                delete(PasswordResetAttempt).where(
                    PasswordResetAttempt.id == attempt_id,
                )
            )


def test_account_deletion_rolls_back_on_transaction_failure(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """A failed deletion must preserve the account and its records."""
    administrator_id, user_id = deletion_accounts

    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    session_ids, access_token, _ = _create_dependent_records(
        test_engine,
        user_id=user_id,
    )

    historical_event_id = uuid7()

    with Session(test_engine) as session:
        with session.begin():
            session.add(
                AuditLog(
                    id=historical_event_id,
                    actor_user_id=administrator_id,
                    target_user_id=user_id,
                    action="user.created",
                )
            )

    # Fail after SQL execution but before transaction commit.
    def fail_after_flush(
        _session: Session,
        _flush_context: object,
    ) -> None:
        raise RuntimeError("Simulated account deletion failure")

    with Session(test_engine) as session:
        event.listen(
            session,
            "after_flush_postexec",
            fail_after_flush,
        )

        with pytest.raises(
            RuntimeError,
            match="Simulated account deletion failure",
        ):
            delete_user(
                session,
                access_token=administrator_token,
                user_id=user_id,
            )

    # Verify the complete transaction was rolled back.
    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.status == "active"

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=False,
        )

        assert (
            session.get(
                AuditLog,
                historical_event_id,
            )
            is not None
        )

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action.in_(["user.deleted", "user.deletion.denied"]),
            )
        ).all()

        assert deletion_events == []

        authenticated_user = authenticate_access_token(
            session,
            access_token=access_token,
        )

        assert authenticated_user.id == user_id

    # Retry without fault injection.
    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=administrator_token,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=True,
        )

        assert (
            session.get(
                AuditLog,
                historical_event_id,
            )
            is not None
        )

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(deletion_events) == 1


def test_concurrent_administrator_deletion_preserves_one_admin(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Concurrent deletion cannot remove both active administrators."""
    first_admin_id, second_admin_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(
                User,
                second_admin_id,
            )

            assert second_administrator is not None

            second_administrator.system_role = "administrator"

    first_token = _create_access_credential(
        test_engine,
        user_id=first_admin_id,
    )

    second_token = _create_access_credential(
        test_engine,
        user_id=second_admin_id,
    )

    barrier = Barrier(2, timeout=10)

    def attempt_deletion(
        access_token: str,
        target_id: UUID,
    ) -> str:
        """Attempt deletion through an independent database session."""
        with Session(test_engine) as session:
            barrier.wait()

            try:
                delete_user(
                    session,
                    access_token=access_token,
                    user_id=target_id,
                )
            except InvalidCredentialsError:
                return "rejected"

            return "completed"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(
            attempt_deletion,
            first_token,
            second_admin_id,
        )

        second_future = executor.submit(
            attempt_deletion,
            second_token,
            first_admin_id,
        )

        results = [
            first_future.result(timeout=20),
            second_future.result(timeout=20),
        ]

    assert sorted(results) == ["completed", "rejected"]

    with Session(test_engine) as session:
        administrators = session.scalars(
            select(User).where(
                User.id.in_([first_admin_id, second_admin_id]),
            )
        ).all()

        assert len(administrators) == 1

        survivor = administrators[0]

        assert survivor.status == "active"
        assert survivor.system_role == "administrator"

        if survivor.id == first_admin_id:
            surviving_token = first_token
            deleted_token = second_token
            deleted_user_id = second_admin_id
        else:
            surviving_token = second_token
            deleted_token = first_token
            deleted_user_id = first_admin_id

        assert session.get(User, deleted_user_id) is None

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(deletion_events) == 1

        assert (
            session.scalar(
                select(AuditLog).where(AuditLog.action == "user.deletion.denied")
            )
            is None
        )
        assert deletion_events[0].actor_user_id == survivor.id
        assert deletion_events[0].target_user_id == deleted_user_id

        authenticated_user = authenticate_access_token(
            session,
            access_token=surviving_token,
        )

        assert authenticated_user.id == survivor.id

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=deleted_token,
            )


def test_concurrent_administrator_self_deletion_preserves_one_admin(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Concurrent self-deletion must preserve the last administrator."""
    first_admin_id, second_admin_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(
                User,
                second_admin_id,
            )

            assert second_administrator is not None

            second_administrator.system_role = "administrator"

    first_token = _create_access_credential(
        test_engine,
        user_id=first_admin_id,
    )

    second_token = _create_access_credential(
        test_engine,
        user_id=second_admin_id,
    )

    barrier = Barrier(2, timeout=10)

    def attempt_self_deletion(
        access_token: str,
        user_id: UUID,
    ) -> str:
        """Attempt self-deletion through an independent session."""
        with Session(test_engine) as session:
            barrier.wait()

            try:
                delete_user(
                    session,
                    access_token=access_token,
                    user_id=user_id,
                )
            except LastAdministratorError:
                return "rejected"

            return "completed"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(
            attempt_self_deletion,
            first_token,
            first_admin_id,
        )

        second_future = executor.submit(
            attempt_self_deletion,
            second_token,
            second_admin_id,
        )

        results = [
            first_future.result(timeout=20),
            second_future.result(timeout=20),
        ]

    assert sorted(results) == ["completed", "rejected"]

    with Session(test_engine) as session:
        administrators = session.scalars(
            select(User).where(
                User.id.in_([first_admin_id, second_admin_id]),
            )
        ).all()

        assert len(administrators) == 1

        survivor = administrators[0]

        assert survivor.status == "active"
        assert survivor.system_role == "administrator"

        _assert_denied_deletion_audit(
            session,
            actor_id=survivor.id,
            user_id=survivor.id,
            reason="last_administrator",
        )

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(deletion_events) == 1

        deletion_event = deletion_events[0]

        assert deletion_event.actor_user_id is not None
        assert deletion_event.actor_user_id == deletion_event.target_user_id
        assert deletion_event.actor_user_id != survivor.id

        assert (
            session.get(
                User,
                deletion_event.actor_user_id,
            )
            is None
        )

        surviving_token = first_token if survivor.id == first_admin_id else second_token

        authenticated_user = authenticate_access_token(
            session,
            access_token=surviving_token,
        )

        assert authenticated_user.id == survivor.id


def test_concurrent_suspension_and_deletion_preserve_one_admin(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Suspension and deletion must share the lifecycle safeguard."""
    first_admin_id, second_admin_id = deletion_accounts

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(
                User,
                second_admin_id,
            )

            assert second_administrator is not None

            second_administrator.system_role = "administrator"

    first_token = _create_access_credential(
        test_engine,
        user_id=first_admin_id,
    )

    second_token = _create_access_credential(
        test_engine,
        user_id=second_admin_id,
    )

    barrier = Barrier(2, timeout=10)

    def attempt_deletion() -> str:
        """Attempt deletion of the second administrator."""
        with Session(test_engine) as session:
            barrier.wait()

            try:
                delete_user(
                    session,
                    access_token=first_token,
                    user_id=second_admin_id,
                )
            except InvalidCredentialsError:
                return "rejected"

            return "completed"

    def attempt_suspension() -> str:
        """Attempt suspension of the first administrator."""
        with Session(test_engine) as session:
            barrier.wait()

            try:
                suspend_user(
                    session,
                    actor_id=second_admin_id,
                    user_id=first_admin_id,
                )
            except UserSuspensionNotAllowedError:
                return "rejected"

            return "completed"

    with ThreadPoolExecutor(max_workers=2) as executor:
        deletion_future = executor.submit(attempt_deletion)
        suspension_future = executor.submit(attempt_suspension)

        deletion_result = deletion_future.result(timeout=20)
        suspension_result = suspension_future.result(timeout=20)

    assert sorted([deletion_result, suspension_result]) == ["completed", "rejected"]

    with Session(test_engine) as session:
        first_administrator = session.get(
            User,
            first_admin_id,
        )

        second_administrator = session.get(
            User,
            second_admin_id,
        )

        if deletion_result == "completed":
            assert first_administrator is not None
            assert first_administrator.status == "active"
            assert second_administrator is None

            surviving_token = first_token
            invalidated_token = second_token
            surviving_user_id = first_admin_id
            expected_action = "user.deleted"

        else:
            assert first_administrator is not None
            assert first_administrator.status == "suspended"

            assert second_administrator is not None
            assert second_administrator.status == "active"

            surviving_token = second_token
            invalidated_token = first_token
            surviving_user_id = second_admin_id
            expected_action = "user.suspended"

        events = session.scalars(
            select(AuditLog).where(
                AuditLog.action.in_(["user.deleted", "user.suspended"]),
            )
        ).all()

        assert len(events) == 1

        assert (
            session.scalar(
                select(AuditLog).where(AuditLog.action == "user.deletion.denied")
            )
            is None
        )
        assert events[0].action == expected_action

        authenticated_user = authenticate_access_token(
            session,
            access_token=surviving_token,
        )

        assert authenticated_user.id == surviving_user_id

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=invalidated_token,
            )


@pytest.mark.parametrize(
    "operation",
    ["login", "refresh", "recovery"],
)
@pytest.mark.parametrize(
    "first_operation",
    ["authentication", "deletion"],
)
def test_concurrent_authentication_and_deletion(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    operation: str,
    first_operation: str,
) -> None:
    """Authentication and deletion must serialize on the user account."""
    administrator_id, user_id = deletion_accounts

    password = "A secure deletion race passphrase #8472"

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            email = user.email
            user.password_hash = hash_password(password)

    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    session_ids, original_access_token, original_refresh_token = (
        _create_dependent_records(
            test_engine,
            user_id=user_id,
        )
    )

    recovery_token: str | None = None

    if operation == "recovery":
        # The account already has one active session.
        # A limit of one forces login into the recovery workflow.
        with Session(test_engine) as session:
            recovery_result = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
                session_recovery_expiry_minutes=5,
            )

            assert isinstance(
                recovery_result,
                SessionRecoveryResult,
            )

            recovery_token = recovery_result.token

    first_transaction_ready = Event()
    release_first_transaction = Event()

    first_worker_pid: Queue[int] = Queue()
    second_worker_pid: Queue[int] = Queue()

    def pause_before_commit(_session: Session) -> None:
        """Hold the first transaction open before committing."""
        first_transaction_ready.set()

        if not release_first_transaction.wait(timeout=20):
            raise RuntimeError("Timed out waiting to release the first transaction.")

    def execute_authentication(
        session: Session,
    ) -> LoginResult:
        """Perform the selected authentication operation."""
        if operation == "login":
            result = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=3,
                session_recovery_expiry_minutes=5,
            )

            assert isinstance(result, LoginResult)

            return result

        if operation == "recovery":
            assert recovery_token is not None

            return complete_session_recovery(
                session,
                recovery_token=recovery_token,
                target_session_id=session_ids[0],
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
            )

        return refresh_session(
            session,
            refresh_token=original_refresh_token,
            access_token_expiry_minutes=15,
        )

    def attempt_authentication(
        pid_queue: Queue[int],
        pause_transaction: bool,
    ) -> LoginResult | None:
        """Authenticate through an independent database connection."""
        with test_engine.connect() as connection:
            with connection.begin():
                pid = connection.scalar(text("SELECT pg_backend_pid()"))

                assert isinstance(pid, int)

            with Session(bind=connection) as session:
                if pause_transaction:
                    event.listen(
                        session,
                        "before_commit",
                        pause_before_commit,
                    )

                pid_queue.put(pid)

                try:
                    return execute_authentication(session)

                except InvalidSessionRecoveryTokenError:
                    assert operation == "recovery"
                    return None

                except InvalidCredentialsError:
                    assert operation != "recovery"
                    return None

    def attempt_deletion(
        pid_queue: Queue[int],
        pause_transaction: bool,
    ) -> None:
        """Delete through an independent database connection."""
        with test_engine.connect() as connection:
            with connection.begin():
                pid = connection.scalar(text("SELECT pg_backend_pid()"))

                assert isinstance(pid, int)

            with Session(bind=connection) as session:
                if pause_transaction:
                    event.listen(
                        session,
                        "before_commit",
                        pause_before_commit,
                    )

                pid_queue.put(pid)

                delete_user(
                    session,
                    access_token=administrator_token,
                    user_id=user_id,
                )

    authentication_future: Future[LoginResult | None] | None = None
    deletion_future: Future[None] | None = None

    with ThreadPoolExecutor(max_workers=2) as executor:
        if first_operation == "authentication":
            authentication_future = executor.submit(
                attempt_authentication,
                first_worker_pid,
                True,
            )
        else:
            deletion_future = executor.submit(
                attempt_deletion,
                first_worker_pid,
                True,
            )

        try:
            blocker_pid = first_worker_pid.get(timeout=10)

            assert first_transaction_ready.wait(timeout=10)

            if first_operation == "authentication":
                deletion_future = executor.submit(
                    attempt_deletion,
                    second_worker_pid,
                    False,
                )
            else:
                authentication_future = executor.submit(
                    attempt_authentication,
                    second_worker_pid,
                    False,
                )

            worker_pid = second_worker_pid.get(timeout=10)

            _wait_for_database_block(
                test_engine,
                blocker_pid=blocker_pid,
                worker_pid=worker_pid,
            )

        finally:
            # Always release the first transaction, even on test failure.
            release_first_transaction.set()

        assert authentication_future is not None
        assert deletion_future is not None

        authentication_result = authentication_future.result(timeout=20)
        deletion_future.result(timeout=20)

    if first_operation == "authentication":
        assert authentication_result is not None

        if authentication_result.session_id not in session_ids:
            session_ids.append(authentication_result.session_id)

    else:
        assert authentication_result is None

    # No authentication records may survive the deletion.
    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=True,
        )

        deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(deletion_events) == 1
        assert deletion_events[0].actor_user_id == administrator_id

        recovery_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.recovered",
            )
        ).all()

        if operation == "recovery" and first_operation == "authentication":
            assert authentication_result is not None
            assert len(recovery_events) == 1

            recovery_event = recovery_events[0]

            assert recovery_event.actor_user_id == user_id
            assert recovery_event.target_user_id == user_id
            assert recovery_event.event_metadata == {
                "revoked_session_id": str(session_ids[0]),
                "replacement_session_id": str(authentication_result.session_id),
            }
        else:
            assert recovery_events == []

        authenticated_user = authenticate_access_token(
            session,
            access_token=administrator_token,
        )

        assert authenticated_user.id == administrator_id

    # Credentials issued before deletion must be invalid.
    access_tokens = [original_access_token]
    refresh_tokens = [original_refresh_token]

    # Credentials issued by the competing transaction must also be invalid.
    if authentication_result is not None:
        access_tokens.append(authentication_result.access_token)
        refresh_tokens.append(authentication_result.refresh_token)

    for access_token in access_tokens:
        with Session(test_engine) as session:
            with pytest.raises(InvalidCredentialsError):
                authenticate_access_token(
                    session,
                    access_token=access_token,
                )

    for refresh_token in refresh_tokens:
        with Session(test_engine) as session:
            with pytest.raises(InvalidCredentialsError):
                refresh_session(
                    session,
                    refresh_token=refresh_token,
                    access_token_expiry_minutes=15,
                )

    with Session(test_engine) as session:
        if operation == "recovery":
            with pytest.raises(InvalidSessionRecoveryTokenError):
                execute_authentication(session)
        else:
            with pytest.raises(InvalidCredentialsError):
                execute_authentication(session)


@pytest.mark.parametrize(
    "purpose",
    ["account_activation", "password_reset", "email_change"],
)
@pytest.mark.parametrize("first_operation", ["credential", "deletion"])
def test_concurrent_one_time_credential_and_deletion(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    purpose: str,
    first_operation: str,
) -> None:
    """One-time credential consumption and deletion must serialize."""
    administrator_id, user_id = deletion_accounts
    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    raw_token = generate_token()
    now = datetime.now(UTC)
    password = "A secure one-time deletion race passphrase #8472"
    pending_email = f"changed-{user_id.hex}@example.com"
    session_ids: list[UUID] = []

    if purpose != "account_activation":
        session_ids, _, _ = _create_dependent_records(
            test_engine,
            user_id=user_id,
        )

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)
            assert user is not None

            if purpose == "account_activation":
                user.status = "pending"
                user.password_hash = None

            # Replace any fixture credential for the selected purpose.
            session.execute(
                delete(OneTimeToken).where(
                    OneTimeToken.user_id == user_id,
                    OneTimeToken.purpose == purpose,
                )
            )

            session.add(
                OneTimeToken(
                    user_id=user_id,
                    purpose=purpose,
                    token_hash=hash_token(raw_token),
                    pending_email=(
                        pending_email if purpose == "email_change" else None
                    ),
                    created_at=now,
                    expires_at=now + timedelta(minutes=30),
                )
            )

    expected_error: type[Exception]
    if purpose == "account_activation":
        expected_error = InvalidActivationTokenError
    elif purpose == "password_reset":
        expected_error = InvalidPasswordResetTokenError
    else:
        expected_error = InvalidEmailChangeTokenError

    def consume_credential(session: Session) -> None:
        """Execute the actual one-time credential application operation."""
        if purpose == "account_activation":
            activate_user(session, token=raw_token, password=password)
        elif purpose == "password_reset":
            reset_user_password(session, token=raw_token, new_password=password)
        else:
            verify_email_change(session, token=raw_token)

    first_transaction_ready = Event()
    release_first_transaction = Event()
    first_worker_pid: Queue[int] = Queue()
    second_worker_pid: Queue[int] = Queue()

    def pause_before_commit(_session: Session) -> None:
        """Hold the first transaction open before committing."""
        first_transaction_ready.set()
        if not release_first_transaction.wait(timeout=20):
            raise RuntimeError("Timed out waiting to release the first transaction.")

    def attempt_operation(
        operation: str,
        pid_queue: Queue[int],
        pause_transaction: bool,
    ) -> bool:
        """Run a competing operation on an independent connection."""
        with test_engine.connect() as connection:
            with connection.begin():
                pid = connection.scalar(text("SELECT pg_backend_pid()"))
                assert isinstance(pid, int)

            with Session(bind=connection) as session:
                if pause_transaction:
                    event.listen(session, "before_commit", pause_before_commit)

                pid_queue.put(pid)

                if operation == "deletion":
                    delete_user(
                        session,
                        access_token=administrator_token,
                        user_id=user_id,
                    )
                else:
                    try:
                        consume_credential(session)
                    except expected_error:
                        return False

                return True

    second_operation = "deletion" if first_operation == "credential" else "credential"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(
            attempt_operation, first_operation, first_worker_pid, True
        )

        try:
            blocker_pid = first_worker_pid.get(timeout=10)
            assert first_transaction_ready.wait(timeout=10)

            second_future = executor.submit(
                attempt_operation, second_operation, second_worker_pid, False
            )

            worker_pid = second_worker_pid.get(timeout=10)
            _wait_for_database_block(
                test_engine,
                blocker_pid=blocker_pid,
                worker_pid=worker_pid,
            )
        finally:
            release_first_transaction.set()

        assert first_future.result(timeout=20) is True
        assert second_future.result(timeout=20) is (first_operation == "credential")

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=True,
        )

        audit_events = session.scalars(
            select(AuditLog).where(AuditLog.target_user_id == user_id)
        ).all()

        expected_actions = ["user.deleted"]
        if first_operation == "credential":
            if purpose == "account_activation":
                expected_actions.append("user.activated")
            elif purpose == "password_reset":
                expected_actions.append("user.password_reset_completed")
            elif purpose == "email_change":
                expected_actions.append("user.email_change.verified")

        assert sorted(item.action for item in audit_events) == sorted(expected_actions)

        deletion_event = next(
            item for item in audit_events if item.action == "user.deleted"
        )
        assert deletion_event.actor_user_id == administrator_id

        authenticated_user = authenticate_access_token(
            session,
            access_token=administrator_token,
        )
        assert authenticated_user.id == administrator_id

    with Session(test_engine) as session:
        with pytest.raises(expected_error):
            consume_credential(session)


@pytest.mark.parametrize(
    "credential_state",
    [
        "expired_access_token",
        "expired_session",
        "revoked_session",
        "suspended_account",
        "pending_account",
        "password_reset_required",
    ],
)
def test_deletion_rejects_ineligible_administrator_credentials(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    credential_state: str,
) -> None:
    """An ineligible administrator credential must not authorize deletion."""
    administrator_id, user_id = deletion_accounts
    access_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )

    with Session(test_engine) as session:
        with session.begin():
            administrator = session.get(User, administrator_id)
            stored_token = session.scalar(
                select(AccessToken).where(
                    AccessToken.token_hash == hash_token(access_token),
                )
            )
            assert administrator is not None
            assert stored_token is not None

            login_session = session.get(LoginSession, stored_token.session_id)
            assert login_session is not None

            now = datetime.now(UTC)

            if credential_state == "expired_access_token":
                stored_token.created_at = now - timedelta(hours=1)
                stored_token.expires_at = now - timedelta(minutes=1)
            elif credential_state == "expired_session":
                login_session.created_at = now - timedelta(days=8)
                login_session.expires_at = now - timedelta(days=1)
            elif credential_state == "revoked_session":
                login_session.refresh_token_hash = None
                login_session.revoked_at = now
                login_session.revocation_reason = "logout"
            elif credential_state == "suspended_account":
                administrator.status = "suspended"
            elif credential_state == "pending_account":
                administrator.status = "pending"
                administrator.password_hash = None
            else:
                assert credential_state == "password_reset_required"
                administrator.password_reset_required = True

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            delete_user(
                session,
                access_token=access_token,
                user_id=user_id,
            )

    with Session(test_engine) as session:
        target = session.get(User, user_id)
        assert target is not None
        assert target.status == "active"

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action.in_(["user.deleted", "user.deletion.denied"]),
            )
        ).all()
        assert audit_events == []


def test_recreated_account_does_not_inherit_deleted_identity(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """Reusing an email must not restore the previous account's identity."""
    administrator_id, old_user_id = deletion_accounts
    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )
    old_password = "Old deletion identity passphrase #8472"
    new_password = "New deletion identity passphrase #9483"
    old_activation_token = generate_token()
    old_reset_token = generate_token()
    old_email_token = generate_token()
    old_recovery_token = generate_token()
    historical_event_id = uuid7()
    now = datetime.now(UTC)

    with Session(test_engine) as session:
        with session.begin():
            old_user = session.get(User, old_user_id)
            assert old_user is not None
            email = old_user.email
            old_user.password_hash = hash_password(old_password)

            for purpose, token in (
                ("account_activation", old_activation_token),
                ("password_reset", old_reset_token),
                ("email_change", old_email_token),
            ):
                session.add(
                    OneTimeToken(
                        user_id=old_user_id,
                        purpose=purpose,
                        token_hash=hash_token(token),
                        pending_email=(
                            f"changed-{old_user_id.hex}@example.com"
                            if purpose == "email_change"
                            else None
                        ),
                        created_at=now,
                        expires_at=now + timedelta(hours=1),
                    )
                )

            session.add(
                SessionRecoveryToken(
                    user_id=old_user_id,
                    token_hash=hash_token(old_recovery_token),
                    created_at=now,
                    expires_at=now + timedelta(minutes=5),
                )
            )
            session.add(
                AuditLog(
                    id=historical_event_id,
                    actor_user_id=old_user_id,
                    target_user_id=old_user_id,
                    action="user.profile_updated",
                )
            )

    with Session(test_engine) as session:
        old_login = login_user(
            session,
            email=email,
            password=old_password,
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
            session_recovery_expiry_minutes=5,
        )
        assert isinstance(old_login, LoginResult)

    with Session(test_engine) as session:
        delete_user(
            session,
            access_token=administrator_token,
            user_id=old_user_id,
        )

    with Session(test_engine) as session:
        recreated_user = create_user(
            session,
            actor_id=administrator_id,
            email=email,
            display_name="Recreated Account",
        )
        new_user_id = recreated_user.id
        assert new_user_id != old_user_id
        assert recreated_user.status == "pending"

    # An old activation credential cannot activate the new pending account.
    with Session(test_engine) as session:
        with pytest.raises(InvalidActivationTokenError):
            activate_user(
                session,
                token=old_activation_token,
                password=new_password,
            )

    with Session(test_engine) as session:
        activation_token, _ = issue_activation_token(
            session,
            actor_id=administrator_id,
            user_id=new_user_id,
            expiry_hours=24,
        )

    with Session(test_engine) as session:
        activate_user(session, token=activation_token, password=new_password)

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            login_user(
                session,
                email=email,
                password=old_password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=5,
            )

    with Session(test_engine) as session:
        new_login = login_user(
            session,
            email=email,
            password=new_password,
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
            session_recovery_expiry_minutes=5,
        )
        assert isinstance(new_login, LoginResult)
        assert new_login.session_id != old_login.session_id

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(session, access_token=old_login.access_token)

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            refresh_session(
                session,
                refresh_token=old_login.refresh_token,
                access_token_expiry_minutes=15,
            )

    with Session(test_engine) as session:
        with pytest.raises(InvalidPasswordResetTokenError):
            reset_user_password(
                session,
                token=old_reset_token,
                new_password=old_password,
            )

    with Session(test_engine) as session:
        with pytest.raises(InvalidEmailChangeTokenError):
            verify_email_change(session, token=old_email_token)

    with Session(test_engine) as session:
        with pytest.raises(InvalidSessionRecoveryTokenError):
            complete_session_recovery(
                session,
                recovery_token=old_recovery_token,
                target_session_id=new_login.session_id,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
            )

    with Session(test_engine) as session:
        assert session.get(User, old_user_id) is None
        assert session.get(LoginSession, old_login.session_id) is None

        authenticated_user = authenticate_access_token(
            session,
            access_token=new_login.access_token,
        )
        assert authenticated_user.id == new_user_id
        assert authenticated_user.email == email
        assert authenticated_user.status == "active"

        historical_event = session.get(AuditLog, historical_event_id)
        assert historical_event is not None
        assert historical_event.actor_user_id == old_user_id
        assert historical_event.target_user_id == old_user_id

        deletion_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == old_user_id,
                AuditLog.action == "user.deleted",
            )
        )
        assert deletion_event is not None
        assert deletion_event.actor_user_id == administrator_id

        new_deletion_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == new_user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()
        assert new_deletion_events == []


@pytest.mark.parametrize("expiry_kind", ["access_token", "session"])
def test_deletion_rejects_credential_expired_while_waiting_for_session_lock(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
    monkeypatch: pytest.MonkeyPatch,
    expiry_kind: str,
) -> None:
    """Deletion must revalidate expiry after acquiring the actor session lock."""
    administrator_id, user_id = deletion_accounts
    administrator_token = _create_access_credential(
        test_engine,
        user_id=administrator_id,
    )
    session_ids, _, _ = _create_dependent_records(
        test_engine,
        user_id=user_id,
    )

    with Session(test_engine) as session:
        with session.begin():
            access = session.scalar(
                select(AccessToken).where(
                    AccessToken.token_hash == hash_token(administrator_token),
                )
            )
            assert access is not None
            actor_session_id = access.session_id

            if expiry_kind == "access_token":
                expires_at = access.expires_at
            else:
                actor_session = session.get(LoginSession, actor_session_id)
                assert actor_session is not None
                # Set both expiries to the session boundary, as issued by
                # authentication when the remaining session lifetime is short.
                actor_session.expires_at = access.expires_at
                expires_at = actor_session.expires_at

    credential_expired = Event()
    worker_pid: Queue[int] = Queue()

    class DeletionClock:
        """Advance application time only after PostgreSQL confirms the wait."""

        @staticmethod
        def now(tz: tzinfo | None = None) -> datetime:
            if credential_expired.is_set():
                current = expires_at
            else:
                current = expires_at - timedelta(seconds=1)

            if tz is None:
                return current.replace(tzinfo=None)

            return current.astimezone(tz)

    def attempt_deletion() -> None:
        """Attempt deletion on a separate PostgreSQL connection."""
        with test_engine.connect() as connection:
            with connection.begin():
                pid = connection.scalar(text("SELECT pg_backend_pid()"))
                assert isinstance(pid, int)

            worker_pid.put(pid)

            with Session(bind=connection) as session:
                with pytest.raises(InvalidCredentialsError):
                    delete_user(
                        session,
                        access_token=administrator_token,
                        user_id=user_id,
                    )

    with monkeypatch.context() as patch:
        patch.setattr(user_service, "datetime", DeletionClock)

        with ThreadPoolExecutor(max_workers=1) as executor:
            with Session(test_engine) as locking_session:
                with locking_session.begin():
                    actor_session = locking_session.scalar(
                        select(LoginSession)
                        .where(LoginSession.id == actor_session_id)
                        .with_for_update()
                    )
                    assert actor_session is not None

                    blocker_pid = locking_session.scalar(
                        text("SELECT pg_backend_pid()")
                    )
                    assert isinstance(blocker_pid, int)

                    future = executor.submit(attempt_deletion)

                    _wait_for_database_block(
                        test_engine,
                        blocker_pid=blocker_pid,
                        worker_pid=worker_pid.get(timeout=10),
                    )
                    assert not future.done()

                    credential_expired.set()

            # The locking transaction has committed and released its lock.
            future.result(timeout=20)

    with Session(test_engine) as session:
        assert session.get(User, administrator_id) is not None
        assert session.get(User, user_id) is not None

        _assert_dependent_record_counts(
            session,
            user_id=user_id,
            session_ids=session_ids,
            deleted=False,
        )

        deletion_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action.in_(["user.deleted", "user.deletion.denied"]),
            )
        )
        assert deletion_event is None


def test_denied_deletion_audit_failure_preserves_account(
    test_engine: Engine,
    deletion_accounts: tuple[UUID, UUID],
) -> None:
    """A failed denial audit must propagate and preserve the target account."""
    administrator_id, user_id = deletion_accounts
    access_token = _create_access_credential(test_engine, user_id=user_id)
    session_ids, administrator_token, _ = _create_dependent_records(
        test_engine,
        user_id=administrator_id,
    )

    def fail_after_flush(
        _session: Session,
        _flush_context: object,
    ) -> None:
        raise RuntimeError("Simulated denied deletion audit failure")

    with Session(test_engine) as session:
        event.listen(session, "after_flush_postexec", fail_after_flush)

        with pytest.raises(
            RuntimeError,
            match="Simulated denied deletion audit failure",
        ):
            delete_user(
                session,
                access_token=access_token,
                user_id=administrator_id,
            )

        assert not session.in_transaction()

    with Session(test_engine) as session:
        assert session.get(User, user_id) is not None
        administrator = session.get(User, administrator_id)
        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.system_role == "administrator"

        _assert_dependent_record_counts(
            session,
            user_id=administrator_id,
            session_ids=session_ids,
            deleted=False,
        )

        assert (
            session.scalar(
                select(AuditLog).where(
                    AuditLog.action.in_(["user.deleted", "user.deletion.denied"])
                )
            )
            is None
        )

        assert (
            authenticate_access_token(
                session,
                access_token=administrator_token,
            ).id
            == administrator_id
        )

    # Retrying without fault injection must persist the denial normally.
    with Session(test_engine) as session:
        with pytest.raises(UserDeletionNotAllowedError):
            delete_user(
                session,
                access_token=access_token,
                user_id=administrator_id,
            )

        assert not session.in_transaction()

    with Session(test_engine) as session:
        _assert_denied_deletion_audit(
            session,
            actor_id=user_id,
            user_id=administrator_id,
            reason="forbidden",
        )
        assert session.get(User, administrator_id) is not None
