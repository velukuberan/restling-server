"""PostgreSQL integration tests for recovery credential invalidation."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from typing import Literal
from uuid import UUID

import pytest
from sqlalchemy import Connection, Engine, event, select
from sqlalchemy.orm import Mapper, Session

from restling_server.users.models import (
    AuditLog,
    LoginSession,
    OneTimeToken,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import (
    hash_password,
    verify_password,
)
from restling_server.users.service import (
    EmailAlreadyExistsError,
    InvalidCurrentPasswordError,
    InvalidEmailChangeTokenError,
    InvalidPasswordResetTokenError,
    InvalidSessionRecoveryTokenError,
    LoginResult,
    PasswordUnchangedError,
    SessionRecoveryResult,
    cancel_email_change,
    change_user_email_as_administrator,
    change_user_password,
    complete_session_recovery,
    issue_password_reset_token,
    list_session_recovery_sessions,
    login_user,
    logout_session,
    refresh_session,
    reset_user_password,
    restore_user,
    revoke_administrator_user_session,
    revoke_administrator_user_sessions,
    revoke_all_user_sessions,
    revoke_other_sessions,
    revoke_user_session,
    suspend_user,
    verify_email_change,
)
from restling_server.users.tokens import generate_token, hash_token

EMAIL = "recovery-invalidation@example.com"
ADMIN_EMAIL = "recovery-administrator@example.com"
NEW_EMAIL = "recovery-updated@example.com"

PASSWORD = "A secure session recovery passphrase #8472"
NEW_PASSWORD = "A different secure passphrase #9531"


def create_account(
    session: Session,
    *,
    email: str = EMAIL,
    system_role: Literal["user", "administrator"] = "user",
) -> UUID:
    """Persist an active account for invalidation testing."""
    with session.begin():
        user = User(
            email=email,
            normalized_email=email.casefold(),
            display_name="Recovery Invalidation Test User",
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
    email: str = EMAIL,
    password: str = PASSWORD,
) -> LoginResult:
    """Create a normal login session using the application service."""
    result = login_user(
        session,
        email=email,
        password=password,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
        session_recovery_expiry_minutes=5,
    )

    assert isinstance(result, LoginResult)

    return result


def issue_recovery(
    session: Session,
    *,
    email: str = EMAIL,
) -> str:
    """Obtain a recovery credential through the real login service."""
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


def assert_recovery_revoked(
    session: Session,
    *,
    recovery_token: str,
    user_id: UUID,
    target_session_id: UUID,
) -> None:
    """Verify persisted revocation and rejection by both recovery services."""
    with session.begin():
        stored = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored is not None
        assert stored.user_id == user_id
        assert stored.revoked_at is not None
        assert stored.consumed_at is None

    with session.begin():
        with pytest.raises(InvalidSessionRecoveryTokenError):
            list_session_recovery_sessions(
                session,
                recovery_token=recovery_token,
            )

    with pytest.raises(InvalidSessionRecoveryTokenError):
        complete_session_recovery(
            session,
            recovery_token=recovery_token,
            target_session_id=target_session_id,
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
        )


def assert_recovery_preserved(
    session: Session,
    *,
    recovery_token: str,
    user_id: UUID,
    expected_session_ids: set[UUID],
) -> None:
    """Verify that recovery authorization remains valid and unchanged."""
    with session.begin():
        stored = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored is not None
        assert stored.user_id == user_id
        assert stored.revoked_at is None
        assert stored.consumed_at is None
        assert stored.expires_at > datetime.now(UTC)

        results = list_session_recovery_sessions(
            session,
            recovery_token=recovery_token,
        )

        assert {item.session_id for item in results} == expected_session_ids


def test_password_change_revokes_recovery_credentials(
    db_session: Session,
) -> None:
    """Changing a password permanently invalidates recovery credentials."""
    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    first_recovery = issue_recovery(db_session)
    second_recovery = issue_recovery(db_session)

    change_user_password(
        db_session,
        access_token=first.access_token,
        current_password=PASSWORD,
        new_password=NEW_PASSWORD,
    )

    replacement = login(
        db_session,
        password=NEW_PASSWORD,
    )

    for recovery_token in (first_recovery, second_recovery):
        assert_recovery_revoked(
            db_session,
            recovery_token=recovery_token,
            user_id=user_id,
            target_session_id=replacement.session_id,
        )


def test_password_reset_revokes_recovery_credentials(
    db_session: Session,
) -> None:
    """Resetting a password permanently invalidates recovery credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    reset_token, _ = issue_password_reset_token(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
        expiry_minutes=15,
    )

    reset_user_password(
        db_session,
        token=reset_token,
        new_password=NEW_PASSWORD,
    )

    replacement = login(
        db_session,
        password=NEW_PASSWORD,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )


def test_account_suspension_revokes_recovery_credentials(
    db_session: Session,
) -> None:
    """Suspending an account permanently revokes recovery authorization."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    suspend_user(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=first.session_id,
    )

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "suspended"


def test_restoration_does_not_revive_recovery_credentials(
    db_session: Session,
) -> None:
    """Restoring account eligibility cannot revive revoked credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    suspend_user(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
    )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored is not None
        assert stored.revoked_at is not None

        original_revocation = stored.revoked_at

    restore_user(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
    )

    replacement = login(db_session)

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored is not None
        assert stored.revoked_at == original_revocation


def test_restoration_revokes_outstanding_recovery_credentials(
    db_session: Session,
) -> None:
    """Restoration defensively revokes previously outstanding credentials."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    # Simulate suspension before recovery invalidation was introduced.
    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        user.status = "suspended"

    restore_user(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=first.session_id,
    )

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.status == "active"


def test_email_change_revokes_recovery_credentials(
    db_session: Session,
) -> None:
    """A verified email change invalidates previous recovery authorization."""

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    verification_token = generate_token()
    now = datetime.now(UTC)

    with db_session.begin():
        db_session.add(
            OneTimeToken(
                user_id=user_id,
                purpose="email_change",
                token_hash=hash_token(verification_token),
                pending_email=NEW_EMAIL,
                created_at=now,
                expires_at=now + timedelta(minutes=15),
            )
        )

    old_email, new_email = verify_email_change(
        db_session,
        token=verification_token,
    )

    assert old_email == EMAIL
    assert new_email == NEW_EMAIL

    replacement = login(
        db_session,
        email=NEW_EMAIL,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )


def test_administrator_email_change_revokes_recovery_credentials(
    db_session: Session,
) -> None:
    """Administrator email changes invalidate the target's recovery tokens."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    change_user_email_as_administrator(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
        email=NEW_EMAIL,
        current_password=PASSWORD,
    )

    replacement = login(
        db_session,
        email=NEW_EMAIL,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )


def test_administrator_revoke_all_invalidates_recovery_credentials(
    db_session: Session,
) -> None:
    """Administrator revoke-all permanently invalidates recovery tokens."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    revoke_administrator_user_sessions(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
    )

    replacement = login(db_session)

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )


def test_user_revoke_all_invalidates_recovery_credentials(
    db_session: Session,
) -> None:
    """Self-service revoke-all permanently invalidates recovery tokens."""
    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    revoke_all_user_sessions(
        db_session,
        access_token=first.access_token,
    )

    replacement = login(db_session)

    assert_recovery_revoked(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        target_session_id=replacement.session_id,
    )


def test_invalidation_preserves_consumed_recovery_credentials(
    db_session: Session,
) -> None:
    """Lifecycle invalidation must not modify consumed credentials."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    consumed_recovery = issue_recovery(db_session)

    replacement = complete_session_recovery(
        db_session,
        recovery_token=consumed_recovery,
        target_session_id=first.session_id,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
    )

    outstanding_recovery = issue_recovery(db_session)

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(consumed_recovery)
            )
        )

        assert stored is not None
        assert stored.consumed_at is not None
        assert stored.revoked_at is None

        original_consumed_at = stored.consumed_at
        original_created_at = stored.created_at
        original_expires_at = stored.expires_at

    change_user_password(
        db_session,
        access_token=second.access_token,
        current_password=PASSWORD,
        new_password=NEW_PASSWORD,
    )

    new_login = login(
        db_session,
        password=NEW_PASSWORD,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=outstanding_recovery,
        user_id=user_id,
        target_session_id=new_login.session_id,
    )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(consumed_recovery)
            )
        )

        assert stored is not None
        assert stored.user_id == user_id
        assert stored.consumed_at == original_consumed_at
        assert stored.created_at == original_created_at
        assert stored.expires_at == original_expires_at
        assert stored.revoked_at is None

        replaced_session = db_session.get(
            LoginSession,
            replacement.session_id,
        )

        assert replaced_session is not None
        assert replaced_session.revoked_at is not None
        assert replaced_session.revocation_reason == "password_changed"


def test_invalidation_preserves_previously_revoked_credentials(
    db_session: Session,
) -> None:
    """Repeated invalidation preserves the original revocation timestamp."""
    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    revoked_recovery = issue_recovery(db_session)
    outstanding_recovery = issue_recovery(db_session)

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(revoked_recovery)
            )
        )

        assert stored is not None

        original_revocation = datetime.now(UTC)
        stored.revoked_at = original_revocation

        original_created_at = stored.created_at
        original_expires_at = stored.expires_at

    change_user_password(
        db_session,
        access_token=first.access_token,
        current_password=PASSWORD,
        new_password=NEW_PASSWORD,
    )

    replacement = login(
        db_session,
        password=NEW_PASSWORD,
    )

    for recovery_token in (
        revoked_recovery,
        outstanding_recovery,
    ):
        assert_recovery_revoked(
            db_session,
            recovery_token=recovery_token,
            user_id=user_id,
            target_session_id=replacement.session_id,
        )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(revoked_recovery)
            )
        )

        assert stored is not None
        assert stored.revoked_at == original_revocation
        assert stored.created_at == original_created_at
        assert stored.expires_at == original_expires_at
        assert stored.consumed_at is None


def test_invalidation_revokes_expired_recovery_credentials(
    db_session: Session,
) -> None:
    """Expired non-terminal credentials are also permanently revoked."""
    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    expired_recovery = issue_recovery(db_session)
    outstanding_recovery = issue_recovery(db_session)

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(expired_recovery)
            )
        )

        assert stored is not None

        now = datetime.now(UTC)

        stored.created_at = now - timedelta(minutes=10)
        stored.expires_at = now - timedelta(minutes=5)

        original_created_at = stored.created_at
        original_expires_at = stored.expires_at

        assert stored.revoked_at is None
        assert stored.consumed_at is None

    revoke_all_user_sessions(
        db_session,
        access_token=first.access_token,
    )

    replacement = login(db_session)

    for recovery_token in (
        expired_recovery,
        outstanding_recovery,
    ):
        assert_recovery_revoked(
            db_session,
            recovery_token=recovery_token,
            user_id=user_id,
            target_session_id=replacement.session_id,
        )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(expired_recovery)
            )
        )

        assert stored is not None
        assert stored.created_at == original_created_at
        assert stored.expires_at == original_expires_at
        assert stored.revoked_at is not None
        assert stored.revoked_at >= original_expires_at
        assert stored.consumed_at is None


def test_invalidation_preserves_other_accounts_recovery_credentials(
    db_session: Session,
) -> None:
    """Account-level invalidation must not affect unrelated accounts."""
    other_email = "other-recovery@example.com"

    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    second_administrator_session = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    administrator_recovery = issue_recovery(
        db_session,
        email=ADMIN_EMAIL,
    )

    target_user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    target_recovery = issue_recovery(db_session)

    other_user_id = create_account(
        db_session,
        email=other_email,
    )

    other_first = login(
        db_session,
        email=other_email,
    )

    other_second = login(
        db_session,
        email=other_email,
    )

    other_recovery = issue_recovery(
        db_session,
        email=other_email,
    )

    change_user_email_as_administrator(
        db_session,
        access_token=administrator.access_token,
        user_id=target_user_id,
        email=NEW_EMAIL,
        current_password=PASSWORD,
    )

    target_replacement = login(
        db_session,
        email=NEW_EMAIL,
    )

    assert_recovery_revoked(
        db_session,
        recovery_token=target_recovery,
        user_id=target_user_id,
        target_session_id=target_replacement.session_id,
    )

    with db_session.begin():
        for recovery_token, owner_id in (
            (administrator_recovery, administrator_id),
            (other_recovery, other_user_id),
        ):
            stored = db_session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None
            assert stored.user_id == owner_id
            assert stored.revoked_at is None
            assert stored.consumed_at is None

        administrator_sessions = list_session_recovery_sessions(
            db_session,
            recovery_token=administrator_recovery,
        )

        assert {item.session_id for item in administrator_sessions} == {
            administrator.session_id,
            second_administrator_session.session_id,
        }

        other_sessions = list_session_recovery_sessions(
            db_session,
            recovery_token=other_recovery,
        )

        assert {item.session_id for item in other_sessions} == {
            other_first.session_id,
            other_second.session_id,
        }

    # Both unaffected recovery credentials must remain fully usable.
    administrator_replacement = complete_session_recovery(
        db_session,
        recovery_token=administrator_recovery,
        target_session_id=second_administrator_session.session_id,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
    )

    other_replacement = complete_session_recovery(
        db_session,
        recovery_token=other_recovery,
        target_session_id=other_first.session_id,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
    )

    assert (
        administrator_replacement.session_id != second_administrator_session.session_id
    )

    assert other_replacement.session_id != other_first.session_id

    with db_session.begin():
        for replacement, owner_id in (
            (administrator_replacement, administrator_id),
            (other_replacement, other_user_id),
        ):
            stored_session = db_session.get(
                LoginSession,
                replacement.session_id,
            )

            assert stored_session is not None
            assert stored_session.user_id == owner_id
            assert stored_session.revoked_at is None


def test_administrator_revoke_all_without_active_sessions_revokes_recovery(
    db_session: Session,
) -> None:
    """Administrator revoke-all invalidates recovery even without sessions."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    first_recovery = issue_recovery(db_session)
    second_recovery = issue_recovery(db_session)

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        now = datetime.now(UTC)

        for login_session in sessions:
            login_session.refresh_token_hash = None
            login_session.revoked_at = now
            login_session.revocation_reason = "logout"

    # Recovery credentials remain outstanding even though
    # no active login sessions are available.
    with db_session.begin():
        for recovery_token in (
            first_recovery,
            second_recovery,
        ):
            stored = db_session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None
            assert stored.revoked_at is None
            assert stored.consumed_at is None

            assert (
                list_session_recovery_sessions(
                    db_session,
                    recovery_token=recovery_token,
                )
                == []
            )

    revoke_administrator_user_sessions(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
    )

    # Repeating recovery-only revocation must remain idempotent.
    revoke_administrator_user_sessions(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
    )

    with db_session.begin():
        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.actor_user_id == administrator_id,
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.revoked",
            )
        ).all()

        assert len(audit_events) == 1

        assert audit_events[0].event_metadata == {
            "revoked_count": 0,
            "revoked_recovery_count": 2,
        }

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert {item.id for item in sessions} == {
            first.session_id,
            second.session_id,
        }

        for login_session in sessions:
            assert login_session.revoked_at == now
            assert login_session.revocation_reason == "logout"
            assert login_session.refresh_token_hash is None

    replacement = login(db_session)

    for recovery_token in (
        first_recovery,
        second_recovery,
    ):
        assert_recovery_revoked(
            db_session,
            recovery_token=recovery_token,
            user_id=user_id,
            target_session_id=replacement.session_id,
        )


@pytest.mark.parametrize(
    "failure_type",
    ["incorrect_password", "unchanged_password"],
)
def test_failed_password_change_preserves_recovery_credentials(
    db_session: Session,
    failure_type: str,
) -> None:
    """A rejected password change must not invalidate recovery."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    if failure_type == "incorrect_password":
        current_password = "An incorrect password #9531"
        new_password = NEW_PASSWORD
        expected_error = InvalidCurrentPasswordError
    else:
        current_password = PASSWORD
        new_password = PASSWORD
        expected_error = PasswordUnchangedError

    with pytest.raises(expected_error):
        change_user_password(
            db_session,
            access_token=first.access_token,
            current_password=current_password,
            new_password=new_password,
        )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_failed_password_reset_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """An invalid password-reset credential cannot invalidate recovery."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    with pytest.raises(InvalidPasswordResetTokenError):
        reset_user_password(
            db_session,
            token=generate_token(),
            new_password=NEW_PASSWORD,
        )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_password_reset_issuance_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Issuing a password-reset credential does not complete a reset."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    reset_token, _ = issue_password_reset_token(
        db_session,
        actor_id=administrator_id,
        user_id=user_id,
        expiry_minutes=15,
    )

    assert reset_token

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_failed_email_verification_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Invalid email verification cannot invalidate recovery authorization."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    with pytest.raises(InvalidEmailChangeTokenError):
        verify_email_change(
            db_session,
            token=generate_token(),
        )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_conflicting_admin_email_change_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """An email uniqueness conflict must not invalidate recovery."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    create_account(
        db_session,
        email=NEW_EMAIL,
    )

    with pytest.raises(EmailAlreadyExistsError):
        change_user_email_as_administrator(
            db_session,
            access_token=administrator.access_token,
            user_id=user_id,
            email=NEW_EMAIL,
            current_password=PASSWORD,
        )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None
        assert user.email == EMAIL


def test_unchanged_admin_email_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Submitting the existing email must not invalidate recovery."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    change_user_email_as_administrator(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
        email=EMAIL,
        current_password=PASSWORD,
    )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_email_change_cancellation_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Cancelling an email-change request does not invalidate recovery."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    verification_token = generate_token()
    now = datetime.now(UTC)

    with db_session.begin():
        db_session.add(
            OneTimeToken(
                user_id=user_id,
                purpose="email_change",
                token_hash=hash_token(verification_token),
                pending_email=NEW_EMAIL,
                created_at=now,
                expires_at=now + timedelta(minutes=15),
            )
        )

    cancel_email_change(
        db_session,
        access_token=first.access_token,
    )

    with db_session.begin():
        stored = db_session.scalar(
            select(OneTimeToken).where(
                OneTimeToken.token_hash == hash_token(verification_token)
            )
        )

        assert stored is not None
        assert stored.revoked_at is not None
        assert stored.consumed_at is None

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


def test_logout_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Logging out one session must not invalidate recovery authorization."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    logout_session(
        db_session,
        access_token=first.access_token,
    )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            second.session_id,
        },
    )

    # Recovery remains usable even below the original session limit.
    replacement = complete_session_recovery(
        db_session,
        recovery_token=recovery_token,
        target_session_id=second.session_id,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=2,
    )

    assert replacement.session_id != second.session_id


def test_individual_session_revocation_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Revoking one owned session must preserve recovery authorization."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    revoke_user_session(
        db_session,
        access_token=first.access_token,
        target_session_id=second.session_id,
    )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
        },
    )


def test_admin_individual_revocation_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Revoking one session as administrator must preserve recovery."""
    create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    revoke_administrator_user_session(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
        target_session_id=second.session_id,
    )

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
        },
    )


def test_revoke_other_sessions_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Keeping the current session must not invalidate recovery."""
    user_id = create_account(db_session)

    first = login(db_session)
    login(db_session)

    recovery_token = issue_recovery(db_session)

    revoked_count = revoke_other_sessions(
        db_session,
        access_token=first.access_token,
    )

    assert revoked_count == 1

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
        },
    )


def test_refresh_rotation_preserves_recovery_credentials(
    db_session: Session,
) -> None:
    """Normal refresh-token rotation must preserve recovery authorization."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery_token = issue_recovery(db_session)

    refreshed = refresh_session(
        db_session,
        refresh_token=first.refresh_token,
        access_token_expiry_minutes=15,
    )

    assert refreshed.session_id == first.session_id
    assert refreshed.refresh_token != first.refresh_token
    assert refreshed.access_token != first.access_token

    assert_recovery_preserved(
        db_session,
        recovery_token=recovery_token,
        user_id=user_id,
        expected_session_ids={
            first.session_id,
            second.session_id,
        },
    )


@pytest.mark.parametrize(
    "operation",
    ["password_change", "suspension", "email_change"],
)
def test_recovery_invalidation_rolls_back_on_persistence_failure(
    test_engine: Engine,
    operation: str,
) -> None:
    """Failed account mutations must roll back recovery invalidation."""
    with Session(test_engine) as session:
        administrator_id = create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        administrator = login(
            session,
            email=ADMIN_EMAIL,
        )

        user_id = create_account(session)

        first = login(session)
        second = login(session)

        recovery_token = issue_recovery(session)

        with session.begin():
            user = session.get(User, user_id)

            assert user is not None
            assert user.password_hash is not None

            original_password_hash = user.password_hash

            stored = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None

            original_created_at = stored.created_at
            original_expires_at = stored.expires_at

    def reject_audit_log_insert(
        _mapper: Mapper[AuditLog],
        _connection: Connection,
        _target: AuditLog,
    ) -> None:
        raise RuntimeError("Simulated account persistence failure")

    event.listen(
        AuditLog,
        "after_insert",
        reject_audit_log_insert,
    )

    try:
        with Session(test_engine) as session:
            with pytest.raises(
                RuntimeError,
                match="Simulated account persistence failure",
            ):
                if operation == "password_change":
                    change_user_password(
                        session,
                        access_token=first.access_token,
                        current_password=PASSWORD,
                        new_password=NEW_PASSWORD,
                    )
                elif operation == "suspension":
                    suspend_user(
                        session,
                        actor_id=administrator_id,
                        user_id=user_id,
                    )
                else:
                    change_user_email_as_administrator(
                        session,
                        access_token=administrator.access_token,
                        user_id=user_id,
                        email=NEW_EMAIL,
                        current_password=PASSWORD,
                    )
    finally:
        event.remove(
            AuditLog,
            "after_insert",
            reject_audit_log_insert,
        )

    # Inspect the committed state using a fresh database session.
    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None
            assert user.status == "active"
            assert user.email == EMAIL
            assert user.normalized_email == EMAIL.casefold()

            password_hash = user.password_hash

            assert password_hash is not None
            assert password_hash == original_password_hash

            assert verify_password(
                PASSWORD,
                password_hash,
            )

            stored = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None
            assert stored.created_at == original_created_at
            assert stored.expires_at == original_expires_at
            assert stored.consumed_at is None
            assert stored.revoked_at is None

            for original in (first, second):
                stored_session = session.get(
                    LoginSession,
                    original.session_id,
                )

                assert stored_session is not None
                assert stored_session.revoked_at is None
                assert stored_session.revocation_reason is None
                assert stored_session.refresh_token_hash == hash_token(
                    original.refresh_token
                )

            audit_events = session.scalars(
                select(AuditLog).where(
                    AuditLog.target_user_id == user_id,
                    AuditLog.action.in_(
                        (
                            "user.password_changed",
                            "user.suspended",
                            "user.email_change.admin",
                        )
                    ),
                )
            ).all()

            assert audit_events == []

        assert_recovery_preserved(
            session,
            recovery_token=recovery_token,
            user_id=user_id,
            expected_session_ids={
                first.session_id,
                second.session_id,
            },
        )

        # Recovery must remain usable after the rollback.
        replacement = complete_session_recovery(
            session,
            recovery_token=recovery_token,
            target_session_id=first.session_id,
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
        )

        assert replacement.session_id != first.session_id


def test_concurrent_recovery_and_password_reset(
    test_engine: Engine,
) -> None:
    """Concurrent recovery cannot survive a completed password reset."""
    with Session(test_engine) as session:
        administrator_id = create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        user_id = create_account(session)

        first = login(session)
        second = login(session)

        recovery_token = issue_recovery(session)

        reset_token, _ = issue_password_reset_token(
            session,
            actor_id=administrator_id,
            user_id=user_id,
            expiry_minutes=15,
        )

    barrier = Barrier(3)

    def attempt_recovery() -> LoginResult | None:
        """Attempt recovery using an independent database session."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            try:
                return complete_session_recovery(
                    session,
                    recovery_token=recovery_token,
                    target_session_id=first.session_id,
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=2,
                )
            except InvalidSessionRecoveryTokenError:
                return None

    def attempt_password_reset() -> None:
        """Reset the password using an independent database session."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            reset_user_password(
                session,
                token=reset_token,
                new_password=NEW_PASSWORD,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        recovery_future = executor.submit(attempt_recovery)
        reset_future = executor.submit(attempt_password_reset)

        barrier.wait(timeout=10)

        recovery_result = recovery_future.result(timeout=15)
        reset_future.result(timeout=15)

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None
            assert user.password_hash is not None
            assert verify_password(
                NEW_PASSWORD,
                user.password_hash,
            )

            sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            expected_session_ids = {
                first.session_id,
                second.session_id,
            }

            if recovery_result is not None:
                expected_session_ids.add(recovery_result.session_id)

            assert {item.id for item in sessions} == expected_session_ids

            assert all(item.revoked_at is not None for item in sessions)

            assert all(item.refresh_token_hash is None for item in sessions)

            stored = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None

            if recovery_result is None:
                assert stored.revoked_at is not None
                assert stored.consumed_at is None
            else:
                assert stored.consumed_at is not None
                assert stored.revoked_at is None

                replacement_session = session.get(
                    LoginSession,
                    recovery_result.session_id,
                )

                assert replacement_session is not None
                assert replacement_session.revocation_reason == "password_reset"

            stored_reset_token = session.scalar(
                select(OneTimeToken).where(
                    OneTimeToken.token_hash == hash_token(reset_token)
                )
            )

            assert stored_reset_token is not None
            assert stored_reset_token.consumed_at is not None

        new_login = login(
            session,
            password=NEW_PASSWORD,
        )

        # Neither a revoked nor consumed recovery credential
        # may replace the newly established login session.
        with pytest.raises(InvalidSessionRecoveryTokenError):
            complete_session_recovery(
                session,
                recovery_token=recovery_token,
                target_session_id=new_login.session_id,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
            )


def test_concurrent_recovery_and_administrator_revoke_all(
    test_engine: Engine,
) -> None:
    """Concurrent recovery cannot survive administrator revoke-all."""
    with Session(test_engine) as session:
        create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        administrator = login(
            session,
            email=ADMIN_EMAIL,
        )

        user_id = create_account(session)

        first = login(session)
        second = login(session)

        recovery_token = issue_recovery(session)

    barrier = Barrier(3)

    def attempt_recovery() -> LoginResult | None:
        """Attempt recovery using an independent database session."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            try:
                return complete_session_recovery(
                    session,
                    recovery_token=recovery_token,
                    target_session_id=first.session_id,
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=2,
                )
            except InvalidSessionRecoveryTokenError:
                return None

    def attempt_revoke_all() -> None:
        """Revoke every session using an independent database session."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            revoke_administrator_user_sessions(
                session,
                access_token=administrator.access_token,
                user_id=user_id,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        recovery_future = executor.submit(attempt_recovery)
        revoke_future = executor.submit(attempt_revoke_all)

        barrier.wait(timeout=10)

        recovery_result = recovery_future.result(timeout=15)
        revoke_future.result(timeout=15)

    with Session(test_engine) as session:
        with session.begin():
            sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            expected_session_ids = {
                first.session_id,
                second.session_id,
            }

            if recovery_result is not None:
                expected_session_ids.add(recovery_result.session_id)

            assert {item.id for item in sessions} == expected_session_ids

            assert all(item.revoked_at is not None for item in sessions)

            assert all(item.refresh_token_hash is None for item in sessions)

            stored = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None

            if recovery_result is None:
                assert stored.revoked_at is not None
                assert stored.consumed_at is None
            else:
                assert stored.consumed_at is not None
                assert stored.revoked_at is None

                replacement_session = session.get(
                    LoginSession,
                    recovery_result.session_id,
                )

                assert replacement_session is not None
                assert replacement_session.revocation_reason == "administrator_revoked"

            administrator_session = session.get(
                LoginSession,
                administrator.session_id,
            )

            assert administrator_session is not None
            assert administrator_session.revoked_at is None
            assert administrator_session.refresh_token_hash == hash_token(
                administrator.refresh_token
            )

            audit_events = session.scalars(
                select(AuditLog).where(
                    AuditLog.target_user_id == user_id,
                    AuditLog.action == "user.sessions.revoked",
                )
            ).all()

            assert len(audit_events) == 1

        new_login = login(session)

        with pytest.raises(InvalidSessionRecoveryTokenError):
            complete_session_recovery(
                session,
                recovery_token=recovery_token,
                target_session_id=new_login.session_id,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
            )


def test_administrator_revoke_all_audits_sessions_and_recovery_credentials(
    db_session: Session,
) -> None:
    """Bulk revocation audits both session and recovery credential counts."""
    administrator_id = create_account(
        db_session,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        db_session,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(db_session)

    login(db_session)
    login(db_session)

    first_recovery = issue_recovery(db_session)
    second_recovery = issue_recovery(db_session)

    revoke_administrator_user_sessions(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
    )

    # A repeated request must not create another audit event.
    revoke_administrator_user_sessions(
        db_session,
        access_token=administrator.access_token,
        user_id=user_id,
    )

    with db_session.begin():
        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.actor_user_id == administrator_id,
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.revoked",
            )
        ).all()

        assert len(audit_events) == 1

        assert audit_events[0].event_metadata == {
            "revoked_count": 2,
            "revoked_recovery_count": 2,
        }

        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        assert all(item.revoked_at is not None for item in sessions)

        assert all(item.refresh_token_hash is None for item in sessions)

        assert all(
            item.revocation_reason == "administrator_revoked" for item in sessions
        )

    replacement = login(db_session)

    for recovery_token in (
        first_recovery,
        second_recovery,
    ):
        assert_recovery_revoked(
            db_session,
            recovery_token=recovery_token,
            user_id=user_id,
            target_session_id=replacement.session_id,
        )


@pytest.mark.parametrize(
    "has_active_sessions",
    [True, False],
)
def test_administrator_revoke_all_rolls_back_recovery_on_audit_failure(
    test_engine: Engine,
    has_active_sessions: bool,
) -> None:
    """Failed audit persistence rolls back all bulk revocation changes."""
    with Session(test_engine) as session:
        administrator_id = create_account(
            session,
            email=ADMIN_EMAIL,
            system_role="administrator",
        )

        administrator = login(
            session,
            email=ADMIN_EMAIL,
        )

        user_id = create_account(session)

        first = login(session)
        second = login(session)

        first_recovery = issue_recovery(session)
        second_recovery = issue_recovery(session)

        if not has_active_sessions:
            logout_session(
                session,
                access_token=first.access_token,
            )

            logout_session(
                session,
                access_token=second.access_token,
            )

        with session.begin():
            original_sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            original_session_states = {
                item.id: (
                    item.revoked_at,
                    item.revocation_reason,
                    item.refresh_token_hash,
                )
                for item in original_sessions
            }

            assert len(original_session_states) == 2

    def reject_audit_log_insert(
        _mapper: Mapper[AuditLog],
        _connection: Connection,
        _target: AuditLog,
    ) -> None:
        raise RuntimeError("Simulated bulk revocation audit failure")

    event.listen(
        AuditLog,
        "after_insert",
        reject_audit_log_insert,
    )

    try:
        with Session(test_engine) as session:
            with pytest.raises(
                RuntimeError,
                match="Simulated bulk revocation audit failure",
            ):
                revoke_administrator_user_sessions(
                    session,
                    access_token=administrator.access_token,
                    user_id=user_id,
                )
    finally:
        event.remove(
            AuditLog,
            "after_insert",
            reject_audit_log_insert,
        )

    # Verify that no revocation changes survived the rollback.
    with Session(test_engine) as session:
        with session.begin():
            stored_sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            actual_session_states = {
                item.id: (
                    item.revoked_at,
                    item.revocation_reason,
                    item.refresh_token_hash,
                )
                for item in stored_sessions
            }

            assert actual_session_states == original_session_states

            audit_events = session.scalars(
                select(AuditLog).where(
                    AuditLog.actor_user_id == administrator_id,
                    AuditLog.target_user_id == user_id,
                    AuditLog.action == "user.sessions.revoked",
                )
            ).all()

            assert audit_events == []

        expected_session_ids: set[UUID] = (
            {first.session_id, second.session_id} if has_active_sessions else set()
        )

        for recovery_token in (
            first_recovery,
            second_recovery,
        ):
            assert_recovery_preserved(
                session,
                recovery_token=recovery_token,
                user_id=user_id,
                expected_session_ids=expected_session_ids,
            )

        # Retry the operation without the simulated failure.
        revoke_administrator_user_sessions(
            session,
            access_token=administrator.access_token,
            user_id=user_id,
        )

        with session.begin():
            audit_events = session.scalars(
                select(AuditLog).where(
                    AuditLog.actor_user_id == administrator_id,
                    AuditLog.target_user_id == user_id,
                    AuditLog.action == "user.sessions.revoked",
                )
            ).all()

            assert len(audit_events) == 1

            assert audit_events[0].event_metadata == {
                "revoked_count": (2 if has_active_sessions else 0),
                "revoked_recovery_count": 2,
            }

        replacement = login(session)

        for recovery_token in (
            first_recovery,
            second_recovery,
        ):
            assert_recovery_revoked(
                session,
                recovery_token=recovery_token,
                user_id=user_id,
                target_session_id=replacement.session_id,
            )
