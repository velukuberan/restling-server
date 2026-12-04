"""PostgreSQL integration tests for mandatory password reset."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from typing import Literal
from uuid import UUID

import pytest
from sqlalchemy import Engine, event, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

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
    AdministratorPasswordResetNotAllowedError,
    InvalidCredentialsError,
    InvalidSessionRecoveryTokenError,
    LastAdministratorError,
    LoginResult,
    PasswordResetNotAllowedError,
    SessionRecoveryResult,
    UserNotFoundError,
    UserSuspensionNotAllowedError,
    authenticate_access_token,
    complete_session_recovery,
    delete_user,
    list_session_recovery_sessions,
    login_user,
    refresh_session,
    require_user_password_reset,
    suspend_user,
)
from restling_server.users.tokens import generate_token, hash_token

ADMIN_EMAIL = "required-reset-admin@example.com"
USER_EMAIL = "required-reset-user@example.com"
PASSWORD = "A secure mandatory reset passphrase #8472"


def create_account(
    session: Session,
    *,
    email: str,
    system_role: Literal["user", "administrator"] = "user",
) -> UUID:
    """Persist an active account for mandatory reset testing."""
    with session.begin():
        user = User(
            email=email,
            normalized_email=email.casefold(),
            display_name="Mandatory Reset Test User",
            status="active",
            system_role=system_role,
            password_hash=hash_password(PASSWORD),
        )

        session.add(user)
        session.flush()

        user_id = user.id

    return user_id


def login(
    session: Session,
    *,
    email: str,
) -> LoginResult:
    """Create a login session using the real application service."""
    result = login_user(
        session,
        email=email,
        password=PASSWORD,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
        session_recovery_expiry_minutes=5,
    )

    assert isinstance(result, LoginResult)

    return result


def issue_session_recovery(
    session: Session,
    *,
    email: str,
) -> str:
    """Obtain a restricted session-recovery credential."""
    result = login_user(
        session,
        email=email,
        password=PASSWORD,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
        session_recovery_expiry_minutes=5,
    )

    assert isinstance(result, SessionRecoveryResult)

    return result.token


def test_mandatory_reset_revokes_existing_credentials(
    db_session: Session,
) -> None:
    """Mandatory reset restricts the account and revokes its credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(db_session, email=ADMIN_EMAIL)
    first_login = login(db_session, email=USER_EMAIL)
    second_login = login(db_session, email=USER_EMAIL)

    recovery_token = issue_session_recovery(
        db_session,
        email=USER_EMAIL,
    )

    now = datetime.now(UTC)

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        original_password_hash = user.password_hash

        reset_token = OneTimeToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        email_change_token = OneTimeToken(
            user_id=user_id,
            purpose="email_change",
            token_hash=hash_token(generate_token()),
            pending_email="required-reset-changed@example.com",
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        db_session.add_all([reset_token, email_change_token])
        db_session.flush()

        reset_token_id = reset_token.id
        email_change_token_id = email_change_token.id

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is True
        assert user.password_hash == original_password_hash
        assert user.email == USER_EMAIL

        login_sessions = db_session.scalars(
            select(LoginSession).where(
                LoginSession.user_id == user_id,
            )
        ).all()

        assert len(login_sessions) == 2

        assert {item.id for item in login_sessions} == {
            first_login.session_id,
            second_login.session_id,
        }

        for login_session in login_sessions:
            assert login_session.revoked_at is not None
            assert login_session.refresh_token_hash is None
            assert login_session.revocation_reason == "password_reset_required"

        for token_id in (reset_token_id, email_change_token_id):
            stored_token = db_session.get(OneTimeToken, token_id)

            assert stored_token is not None
            assert stored_token.revoked_at is not None
            assert stored_token.consumed_at is None

        stored_recovery_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token),
            )
        )

        assert stored_recovery_token is not None
        assert stored_recovery_token.user_id == user_id
        assert stored_recovery_token.revoked_at is not None
        assert stored_recovery_token.consumed_at is None

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == administrator_id
        assert audit_event.target_user_id == user_id
        assert audit_event.event_metadata == {}

        authenticated_administrator = authenticate_access_token(
            db_session,
            access_token=administrator_login.access_token,
        )

        assert authenticated_administrator.id == administrator_id

    for login_result in (first_login, second_login):
        with db_session.begin():
            with pytest.raises(InvalidCredentialsError):
                authenticate_access_token(
                    db_session,
                    access_token=login_result.access_token,
                )

        with pytest.raises(InvalidCredentialsError):
            refresh_session(
                db_session,
                refresh_token=login_result.refresh_token,
                access_token_expiry_minutes=15,
            )

    with db_session.begin():
        with pytest.raises(InvalidSessionRecoveryTokenError):
            list_session_recovery_sessions(
                db_session,
                recovery_token=recovery_token,
            )

    with pytest.raises(InvalidSessionRecoveryTokenError):
        complete_session_recovery(
            db_session,
            recovery_token=recovery_token,
            target_session_id=first_login.session_id,
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
        )


def test_repeated_mandatory_reset_preserves_new_reset_token(
    db_session: Session,
) -> None:
    """Repeated enforcement preserves new recovery credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(db_session, email=ADMIN_EMAIL)

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    now = datetime.now(UTC)

    with db_session.begin():
        reset_token = OneTimeToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        db_session.add(reset_token)
        db_session.flush()

        reset_token_id = reset_token.id

        user = db_session.get(User, user_id)

        assert user is not None

        original_updated_at = user.updated_at

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.password_reset_required is True
        assert user.status == "active"
        assert user.updated_at == original_updated_at

        stored_token = db_session.get(OneTimeToken, reset_token_id)

        assert stored_token is not None
        assert stored_token.revoked_at is None
        assert stored_token.consumed_at is None

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id


@pytest.mark.parametrize(
    "access_token",
    ["", "invalid-access-token"],
)
def test_mandatory_reset_requires_authentication(
    db_session: Session,
    access_token: str,
) -> None:
    """Invalid credentials cannot enforce mandatory password reset."""
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    with pytest.raises(InvalidCredentialsError):
        require_user_password_reset(
            db_session,
            access_token=access_token,
            user_id=user_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.password_reset_required is False

        audit_event = db_session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        )

        assert audit_event is None


def test_ordinary_user_cannot_require_password_reset(
    db_session: Session,
) -> None:
    """Mandatory password reset requires administrator privileges."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    create_account(
        db_session,
        email=USER_EMAIL,
    )

    user_login = login(db_session, email=USER_EMAIL)

    with pytest.raises(AdministratorPasswordResetNotAllowedError):
        require_user_password_reset(
            db_session,
            access_token=user_login.access_token,
            user_id=administrator_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.password_reset_required is False
        assert administrator.status == "active"


def test_mandatory_reset_rejects_unknown_account(
    db_session: Session,
) -> None:
    """An authenticated administrator cannot restrict a missing account."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator_login = login(db_session, email=ADMIN_EMAIL)
    unknown_user_id = uuid7()

    with pytest.raises(UserNotFoundError):
        require_user_password_reset(
            db_session,
            access_token=administrator_login.access_token,
            user_id=unknown_user_id,
        )

    assert not db_session.in_transaction()


def test_mandatory_reset_rejects_pending_account(
    db_session: Session,
) -> None:
    """Pending accounts must complete activation rather than recovery."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(db_session, email=ADMIN_EMAIL)

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        user.status = "pending"
        user.password_hash = None

    with pytest.raises(PasswordResetNotAllowedError):
        require_user_password_reset(
            db_session,
            access_token=administrator_login.access_token,
            user_id=user_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "pending"
        assert user.password_hash is None
        assert user.password_reset_required is False


def test_mandatory_reset_preserves_suspended_account_status(
    db_session: Session,
) -> None:
    """Mandatory reset must not restore a suspended account."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(db_session, email=ADMIN_EMAIL)

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        user.status = "suspended"
        original_password_hash = user.password_hash

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "suspended"
        assert user.password_reset_required is True
        assert user.password_hash == original_password_hash

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id
        assert audit_events[0].event_metadata == {}


@pytest.mark.parametrize(
    "other_administrator_state",
    ["absent", "restricted", "suspended"],
)
def test_last_eligible_administrator_cannot_require_own_password_reset(
    db_session: Session,
    other_administrator_state: str,
) -> None:
    """Mandatory reset must preserve an eligible administrator."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    if other_administrator_state != "absent":
        second_administrator_id = create_account(
            db_session,
            email=USER_EMAIL,
            system_role="administrator",
        )

        with db_session.begin():
            second_administrator = db_session.get(
                User,
                second_administrator_id,
            )

            assert second_administrator is not None

            if other_administrator_state == "restricted":
                second_administrator.password_reset_required = True
            else:
                second_administrator.status = "suspended"

    with pytest.raises(LastAdministratorError):
        require_user_password_reset(
            db_session,
            access_token=administrator_login.access_token,
            user_id=administrator_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.password_reset_required is False

        authenticated_user = authenticate_access_token(
            db_session,
            access_token=administrator_login.access_token,
        )

        assert authenticated_user.id == administrator_id

        login_session = db_session.get(
            LoginSession,
            administrator_login.session_id,
        )

        assert login_session is not None
        assert login_session.revoked_at is None
        assert login_session.refresh_token_hash is not None

        successful_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(successful_events) == 0

        denied_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.password_reset_required.denied",
            )
        ).all()

        assert len(denied_events) == 1

        denied_event = denied_events[0]

        assert denied_event.actor_user_id == administrator_id
        assert denied_event.target_user_id == administrator_id
        assert denied_event.event_metadata == {
            "reason": "last_administrator",
        }


def test_administrator_can_require_own_password_reset(
    db_session: Session,
) -> None:
    """Self-reset is allowed when another eligible administrator remains."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    second_administrator_id = create_account(
        db_session,
        email=USER_EMAIL,
        system_role="administrator",
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    second_administrator_login = login(
        db_session,
        email=USER_EMAIL,
    )

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=administrator_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.password_reset_required is True

        second_administrator = db_session.get(
            User,
            second_administrator_id,
        )

        assert second_administrator is not None
        assert second_administrator.status == "active"
        assert second_administrator.password_reset_required is False

        authenticated_user = authenticate_access_token(
            db_session,
            access_token=second_administrator_login.access_token,
        )

        assert authenticated_user.id == second_administrator_id

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id

    with db_session.begin():
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                db_session,
                access_token=administrator_login.access_token,
            )

    with pytest.raises(InvalidCredentialsError):
        refresh_session(
            db_session,
            refresh_token=administrator_login.refresh_token,
            access_token_expiry_minutes=15,
        )


def test_administrator_can_require_another_administrator_password_reset(
    db_session: Session,
) -> None:
    """An administrator may restrict another eligible administrator."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    second_administrator_id = create_account(
        db_session,
        email=USER_EMAIL,
        system_role="administrator",
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    second_administrator_login = login(
        db_session,
        email=USER_EMAIL,
    )

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=second_administrator_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.password_reset_required is False

        second_administrator = db_session.get(
            User,
            second_administrator_id,
        )

        assert second_administrator is not None
        assert second_administrator.status == "active"
        assert second_administrator.password_reset_required is True

        authenticated_user = authenticate_access_token(
            db_session,
            access_token=administrator_login.access_token,
        )

        assert authenticated_user.id == administrator_id

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == second_administrator_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id

    with db_session.begin():
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                db_session,
                access_token=second_administrator_login.access_token,
            )

    with pytest.raises(InvalidCredentialsError):
        refresh_session(
            db_session,
            refresh_token=second_administrator_login.refresh_token,
            access_token_expiry_minutes=15,
        )


def test_mandatory_reset_preserves_historical_credentials(
    db_session: Session,
) -> None:
    """Mandatory reset must preserve previously finalized credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )
    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    now = datetime.now(UTC)
    created_at = now - timedelta(hours=2)
    finalized_at = now - timedelta(hours=1)

    with db_session.begin():
        revoked_session = LoginSession(
            user_id=user_id,
            refresh_token_hash=None,
            created_at=created_at,
            expires_at=now + timedelta(days=1),
            revoked_at=finalized_at,
            revocation_reason="logout",
        )

        consumed_reset_token = OneTimeToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            consumed_at=finalized_at,
        )

        revoked_reset_token = OneTimeToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            revoked_at=finalized_at,
        )

        consumed_email_change_token = OneTimeToken(
            user_id=user_id,
            purpose="email_change",
            token_hash=hash_token(generate_token()),
            pending_email="previous-email@example.com",
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            consumed_at=finalized_at,
        )

        revoked_email_change_token = OneTimeToken(
            user_id=user_id,
            purpose="email_change",
            token_hash=hash_token(generate_token()),
            pending_email="revoked-email@example.com",
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            revoked_at=finalized_at,
        )

        consumed_recovery_token = SessionRecoveryToken(
            user_id=user_id,
            token_hash=hash_token(generate_token()),
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            consumed_at=finalized_at,
        )

        revoked_recovery_token = SessionRecoveryToken(
            user_id=user_id,
            token_hash=hash_token(generate_token()),
            created_at=created_at,
            expires_at=now + timedelta(minutes=30),
            revoked_at=finalized_at,
        )

        db_session.add_all(
            [
                revoked_session,
                consumed_reset_token,
                revoked_reset_token,
                consumed_email_change_token,
                revoked_email_change_token,
                consumed_recovery_token,
                revoked_recovery_token,
            ]
        )

        db_session.flush()

        revoked_session_id = revoked_session.id

        consumed_token_ids = (
            consumed_reset_token.id,
            consumed_email_change_token.id,
        )

        revoked_token_ids = (
            revoked_reset_token.id,
            revoked_email_change_token.id,
        )

        consumed_recovery_token_id = consumed_recovery_token.id
        revoked_recovery_token_id = revoked_recovery_token.id

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.password_reset_required is True

        stored_session = db_session.get(
            LoginSession,
            revoked_session_id,
        )

        assert stored_session is not None
        assert stored_session.revoked_at == finalized_at
        assert stored_session.revocation_reason == "logout"
        assert stored_session.refresh_token_hash is None

        for token_id in consumed_token_ids:
            stored_token = db_session.get(
                OneTimeToken,
                token_id,
            )

            assert stored_token is not None
            assert stored_token.consumed_at == finalized_at
            assert stored_token.revoked_at is None

        for token_id in revoked_token_ids:
            stored_token = db_session.get(
                OneTimeToken,
                token_id,
            )

            assert stored_token is not None
            assert stored_token.revoked_at == finalized_at
            assert stored_token.consumed_at is None

        stored_consumed_recovery_token = db_session.get(
            SessionRecoveryToken,
            consumed_recovery_token_id,
        )

        assert stored_consumed_recovery_token is not None
        assert stored_consumed_recovery_token.consumed_at == finalized_at
        assert stored_consumed_recovery_token.revoked_at is None

        stored_revoked_recovery_token = db_session.get(
            SessionRecoveryToken,
            revoked_recovery_token_id,
        )

        assert stored_revoked_recovery_token is not None
        assert stored_revoked_recovery_token.revoked_at == finalized_at
        assert stored_revoked_recovery_token.consumed_at is None

        authenticated_administrator = authenticate_access_token(
            db_session,
            access_token=administrator_login.access_token,
        )

        assert authenticated_administrator.id == administrator_id


def test_mandatory_reset_preserves_unrelated_credentials(
    db_session: Session,
) -> None:
    """Mandatory reset must affect only the target account."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    second_administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    recovery_token = issue_session_recovery(
        db_session,
        email=ADMIN_EMAIL,
    )

    now = datetime.now(UTC)

    with db_session.begin():
        reset_token = OneTimeToken(
            user_id=administrator_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        email_change_token = OneTimeToken(
            user_id=administrator_id,
            purpose="email_change",
            token_hash=hash_token(generate_token()),
            pending_email="administrator-changed@example.com",
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        db_session.add_all([reset_token, email_change_token])
        db_session.flush()

        reset_token_id = reset_token.id
        email_change_token_id = email_change_token.id

    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)
        administrator = db_session.get(User, administrator_id)

        assert user is not None
        assert user.password_reset_required is True

        assert administrator is not None
        assert administrator.password_reset_required is False
        assert administrator.status == "active"

        for login_result in (
            administrator_login,
            second_administrator_login,
        ):
            login_session = db_session.get(
                LoginSession,
                login_result.session_id,
            )

            assert login_session is not None
            assert login_session.revoked_at is None
            assert login_session.revocation_reason is None
            assert login_session.refresh_token_hash == hash_token(
                login_result.refresh_token,
            )

            authenticated_user = authenticate_access_token(
                db_session,
                access_token=login_result.access_token,
            )

            assert authenticated_user.id == administrator_id

        for token_id in (
            reset_token_id,
            email_change_token_id,
        ):
            stored_token = db_session.get(
                OneTimeToken,
                token_id,
            )

            assert stored_token is not None
            assert stored_token.revoked_at is None
            assert stored_token.consumed_at is None

        stored_recovery_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token),
            )
        )

        assert stored_recovery_token is not None
        assert stored_recovery_token.revoked_at is None
        assert stored_recovery_token.consumed_at is None


def test_mandatory_reset_rolls_back_on_transaction_failure(
    db_session: Session,
) -> None:
    """Failed enforcement must preserve account and credential state."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    first_login = login(
        db_session,
        email=USER_EMAIL,
    )

    second_login = login(
        db_session,
        email=USER_EMAIL,
    )

    recovery_token = issue_session_recovery(
        db_session,
        email=USER_EMAIL,
    )

    now = datetime.now(UTC)

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        original_password_hash = user.password_hash
        original_updated_at = user.updated_at

        reset_token = OneTimeToken(
            user_id=user_id,
            purpose="password_reset",
            token_hash=hash_token(generate_token()),
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        email_change_token = OneTimeToken(
            user_id=user_id,
            purpose="email_change",
            token_hash=hash_token(generate_token()),
            pending_email="rollback-email@example.com",
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )

        db_session.add_all([reset_token, email_change_token])
        db_session.flush()

        reset_token_id = reset_token.id
        email_change_token_id = email_change_token.id

    def fail_after_flush(
        _session: Session,
        _flush_context: object,
    ) -> None:
        raise RuntimeError("Simulated mandatory reset failure")

    event.listen(
        db_session,
        "after_flush_postexec",
        fail_after_flush,
    )

    try:
        with pytest.raises(
            RuntimeError,
            match="Simulated mandatory reset failure",
        ):
            require_user_password_reset(
                db_session,
                access_token=administrator_login.access_token,
                user_id=user_id,
            )
    finally:
        event.remove(
            db_session,
            "after_flush_postexec",
            fail_after_flush,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is False
        assert user.password_hash == original_password_hash
        assert user.updated_at == original_updated_at

        for login_result in (first_login, second_login):
            login_session = db_session.get(
                LoginSession,
                login_result.session_id,
            )

            assert login_session is not None
            assert login_session.revoked_at is None
            assert login_session.revocation_reason is None
            assert login_session.refresh_token_hash == hash_token(
                login_result.refresh_token,
            )

            authenticated_user = authenticate_access_token(
                db_session,
                access_token=login_result.access_token,
            )

            assert authenticated_user.id == user_id

        for token_id in (reset_token_id, email_change_token_id):
            stored_token = db_session.get(
                OneTimeToken,
                token_id,
            )

            assert stored_token is not None
            assert stored_token.revoked_at is None
            assert stored_token.consumed_at is None

        stored_recovery_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token),
            )
        )

        assert stored_recovery_token is not None
        assert stored_recovery_token.revoked_at is None
        assert stored_recovery_token.consumed_at is None

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert audit_events == []

    # Retry without fault injection.
    require_user_password_reset(
        db_session,
        access_token=administrator_login.access_token,
        user_id=user_id,
    )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.password_reset_required is True
        assert user.status == "active"

        for login_result in (first_login, second_login):
            login_session = db_session.get(
                LoginSession,
                login_result.session_id,
            )

            assert login_session is not None
            assert login_session.revoked_at is not None
            assert login_session.refresh_token_hash is None
            assert login_session.revocation_reason == "password_reset_required"

        for token_id in (reset_token_id, email_change_token_id):
            stored_token = db_session.get(OneTimeToken, token_id)

            assert stored_token is not None
            assert stored_token.revoked_at is not None
            assert stored_token.consumed_at is None

        stored_recovery_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token),
            )
        )

        assert stored_recovery_token is not None
        assert stored_recovery_token.revoked_at is not None
        assert stored_recovery_token.consumed_at is None

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id


def test_denied_mandatory_reset_audit_failure_preserves_account(
    db_session: Session,
) -> None:
    """A failed denial audit must preserve the administrator account."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    with db_session.begin():
        administrator = db_session.get(
            User,
            administrator_id,
        )

        assert administrator is not None

        original_password_hash = administrator.password_hash
        original_updated_at = administrator.updated_at

    def fail_after_flush(
        _session: Session,
        _flush_context: object,
    ) -> None:
        raise RuntimeError("Simulated mandatory reset denial audit failure")

    event.listen(
        db_session,
        "after_flush_postexec",
        fail_after_flush,
    )

    try:
        with pytest.raises(
            RuntimeError,
            match="Simulated mandatory reset denial audit failure",
        ):
            require_user_password_reset(
                db_session,
                access_token=administrator_login.access_token,
                user_id=administrator_id,
            )
    finally:
        event.remove(
            db_session,
            "after_flush_postexec",
            fail_after_flush,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(
            User,
            administrator_id,
        )

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.system_role == "administrator"
        assert administrator.password_reset_required is False
        assert administrator.password_hash == original_password_hash
        assert administrator.updated_at == original_updated_at

        login_session = db_session.get(
            LoginSession,
            administrator_login.session_id,
        )

        assert login_session is not None
        assert login_session.revoked_at is None
        assert login_session.revocation_reason is None
        assert login_session.refresh_token_hash == hash_token(
            administrator_login.refresh_token,
        )

        authenticated_administrator = authenticate_access_token(
            db_session,
            access_token=administrator_login.access_token,
        )

        assert authenticated_administrator.id == administrator_id

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action.in_(
                    [
                        "user.password_reset_required",
                        "user.password_reset_required.denied",
                    ]
                ),
            )
        ).all()

        assert audit_events == []

    # Retry without fault injection.
    with pytest.raises(LastAdministratorError):
        require_user_password_reset(
            db_session,
            access_token=administrator_login.access_token,
            user_id=administrator_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        administrator = db_session.get(
            User,
            administrator_id,
        )

        assert administrator is not None
        assert administrator.password_reset_required is False

        denied_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.password_reset_required.denied",
            )
        ).all()

        assert len(denied_events) == 1
        assert denied_events[0].actor_user_id == administrator_id
        assert denied_events[0].event_metadata == {
            "reason": "last_administrator",
        }


@pytest.mark.parametrize(
    "competing_operation",
    ["mandatory_reset", "suspension", "deletion"],
)
def test_concurrent_administrator_operations_preserve_eligible_admin(
    test_engine: Engine,
    competing_operation: str,
) -> None:
    """Concurrent lifecycle operations must preserve an eligible admin."""
    with Session(test_engine) as session:
        first_administrator_id = create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        second_administrator_id = create_account(
            session,
            email=USER_EMAIL,
            system_role="administrator",
        )

        first_login = login(
            session,
            email=ADMIN_EMAIL,
        )

        second_login = login(
            session,
            email=USER_EMAIL,
        )

    barrier = Barrier(2, timeout=10)

    def attempt_mandatory_reset() -> bool:
        with Session(test_engine) as session:
            barrier.wait()

            try:
                require_user_password_reset(
                    session,
                    access_token=first_login.access_token,
                    user_id=second_administrator_id,
                )
            except InvalidCredentialsError:
                return False

            return True

    def attempt_competing_operation() -> bool:
        with Session(test_engine) as session:
            barrier.wait()

            try:
                if competing_operation == "mandatory_reset":
                    require_user_password_reset(
                        session,
                        access_token=second_login.access_token,
                        user_id=first_administrator_id,
                    )

                elif competing_operation == "suspension":
                    suspend_user(
                        session,
                        actor_id=second_administrator_id,
                        user_id=first_administrator_id,
                    )

                else:
                    delete_user(
                        session,
                        access_token=second_login.access_token,
                        user_id=first_administrator_id,
                    )

            except (
                InvalidCredentialsError,
                UserSuspensionNotAllowedError,
            ):
                return False

            return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        reset_future = executor.submit(
            attempt_mandatory_reset,
        )

        competing_future = executor.submit(
            attempt_competing_operation,
        )

        reset_succeeded = reset_future.result(timeout=20)
        competing_succeeded = competing_future.result(timeout=20)

    # Exactly one administrative operation must succeed.
    assert reset_succeeded != competing_succeeded

    with Session(test_engine) as session:
        administrators = session.scalars(
            select(User).where(
                User.id.in_(
                    [
                        first_administrator_id,
                        second_administrator_id,
                    ]
                )
            )
        ).all()

        eligible_administrators = [
            administrator
            for administrator in administrators
            if (
                administrator.system_role == "administrator"
                and administrator.status == "active"
                and not administrator.password_reset_required
            )
        ]

        assert len(eligible_administrators) == 1

        if reset_succeeded:
            surviving_user_id = first_administrator_id
            surviving_token = first_login.access_token
            invalidated_token = second_login.access_token
            expected_action = "user.password_reset_required"

            restricted_user = session.get(
                User,
                second_administrator_id,
            )

            assert restricted_user is not None
            assert restricted_user.status == "active"
            assert restricted_user.password_reset_required is True

        else:
            surviving_user_id = second_administrator_id
            surviving_token = second_login.access_token
            invalidated_token = first_login.access_token

            affected_user = session.get(
                User,
                first_administrator_id,
            )

            if competing_operation == "mandatory_reset":
                expected_action = "user.password_reset_required"

                assert affected_user is not None
                assert affected_user.status == "active"
                assert affected_user.password_reset_required is True

            elif competing_operation == "suspension":
                expected_action = "user.suspended"

                assert affected_user is not None
                assert affected_user.status == "suspended"

            else:
                expected_action = "user.deleted"

                assert affected_user is None

        assert eligible_administrators[0].id == surviving_user_id

        authenticated_user = authenticate_access_token(
            session,
            access_token=surviving_token,
        )

        assert authenticated_user.id == surviving_user_id

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id.in_(
                    [
                        first_administrator_id,
                        second_administrator_id,
                    ]
                ),
                AuditLog.action.in_(
                    [
                        "user.password_reset_required",
                        "user.suspended",
                        "user.deleted",
                    ]
                ),
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].action == expected_action
        assert audit_events[0].actor_user_id == surviving_user_id

    with Session(test_engine) as session:
        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=invalidated_token,
            )


def test_concurrent_mandatory_reset_is_idempotent(
    test_engine: Engine,
) -> None:
    """Concurrent enforcement must produce only one state change."""
    with Session(test_engine) as session:
        administrator_id = create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        user_id = create_account(
            session,
            email=USER_EMAIL,
        )

        first_login = login(
            session,
            email=ADMIN_EMAIL,
        )

        second_login = login(
            session,
            email=ADMIN_EMAIL,
        )

        user_login = login(
            session,
            email=USER_EMAIL,
        )

    barrier = Barrier(2, timeout=10)

    def attempt_mandatory_reset(
        access_token: str,
    ) -> None:
        with Session(test_engine) as session:
            barrier.wait()

            require_user_password_reset(
                session,
                access_token=access_token,
                user_id=user_id,
            )

            assert not session.in_transaction()

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(
            attempt_mandatory_reset,
            first_login.access_token,
        )

        second_future = executor.submit(
            attempt_mandatory_reset,
            second_login.access_token,
        )

        first_future.result(timeout=20)
        second_future.result(timeout=20)

    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is True

        login_session = session.get(
            LoginSession,
            user_login.session_id,
        )

        assert login_session is not None
        assert login_session.revoked_at is not None
        assert login_session.refresh_token_hash is None
        assert login_session.revocation_reason == "password_reset_required"

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id

        for administrator_login in (
            first_login,
            second_login,
        ):
            authenticated_user = authenticate_access_token(
                session,
                access_token=administrator_login.access_token,
            )

            assert authenticated_user.id == administrator_id

        with pytest.raises(InvalidCredentialsError):
            authenticate_access_token(
                session,
                access_token=user_login.access_token,
            )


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
def test_mandatory_reset_rejects_ineligible_administrator_credentials(
    db_session: Session,
    credential_state: str,
) -> None:
    """Ineligible administrator credentials cannot enforce mandatory reset."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(
        db_session,
        email=USER_EMAIL,
    )

    administrator_login = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_login = login(
        db_session,
        email=USER_EMAIL,
    )

    now = datetime.now(UTC)

    with db_session.begin():
        administrator = db_session.get(
            User,
            administrator_id,
        )

        assert administrator is not None

        login_session = db_session.get(
            LoginSession,
            administrator_login.session_id,
        )

        assert login_session is not None

        stored_access_token = db_session.scalar(
            select(AccessToken).where(
                AccessToken.token_hash == hash_token(administrator_login.access_token),
            )
        )

        assert stored_access_token is not None

        if credential_state == "expired_access_token":
            stored_access_token.created_at = now - timedelta(hours=1)
            stored_access_token.expires_at = now - timedelta(minutes=1)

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

        user = db_session.get(User, user_id)

        assert user is not None

        original_password_hash = user.password_hash
        original_updated_at = user.updated_at

    with pytest.raises(InvalidCredentialsError):
        require_user_password_reset(
            db_session,
            access_token=administrator_login.access_token,
            user_id=user_id,
        )

    assert not db_session.in_transaction()

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is False
        assert user.password_hash == original_password_hash
        assert user.updated_at == original_updated_at

        user_session = db_session.get(
            LoginSession,
            user_login.session_id,
        )

        assert user_session is not None
        assert user_session.revoked_at is None
        assert user_session.revocation_reason is None
        assert user_session.refresh_token_hash == hash_token(
            user_login.refresh_token,
        )

        authenticated_user = authenticate_access_token(
            db_session,
            access_token=user_login.access_token,
        )

        assert authenticated_user.id == user_id

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action.in_(
                    [
                        "user.password_reset_required",
                        "user.password_reset_required.denied",
                    ]
                ),
            )
        ).all()

        assert audit_events == []
