"""PostgreSQL integration tests for restricted session recovery."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from restling_server.users.models import (
    LoginSession,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.service import (
    InvalidSessionRecoveryTokenError,
    LoginResult,
    SessionRecoveryResult,
    list_session_recovery_sessions,
    login_user,
)
from restling_server.users.tokens import generate_token, hash_token

EMAIL = "session-recovery@example.com"
PASSWORD = "A secure session recovery passphrase #8472"


def create_account(
    session: Session,
    *,
    email: str = EMAIL,
) -> UUID:
    """Persist an active account for session-recovery testing."""
    with session.begin():
        user = User(
            email=email,
            normalized_email=email.casefold(),
            display_name="Session Recovery Test User",
            status="active",
            system_role="user",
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
    max_active_sessions: int = 2,
) -> LoginResult:
    """Create a normal login session using the real application service."""
    result = login_user(
        session,
        email=email,
        password=PASSWORD,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=max_active_sessions,
        session_recovery_expiry_minutes=5,
    )

    assert isinstance(result, LoginResult)

    return result


def issue_recovery(
    session: Session,
    *,
    email: str = EMAIL,
    max_active_sessions: int = 2,
) -> SessionRecoveryResult:
    """Obtain a restricted credential through the real login service."""
    result = login_user(
        session,
        email=email,
        password=PASSWORD,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=max_active_sessions,
        session_recovery_expiry_minutes=5,
    )

    assert isinstance(result, SessionRecoveryResult)

    return result


def test_recovery_lists_own_active_sessions(
    db_session: Session,
) -> None:
    """Recovery exposes only the owner's active session metadata."""
    create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    other_email = "other-recovery-user@example.com"

    create_account(db_session, email=other_email)
    foreign = login(db_session, email=other_email)

    recovery = issue_recovery(db_session)

    with db_session.begin():
        results = list_session_recovery_sessions(
            db_session,
            recovery_token=recovery.token,
        )

        assert len(results) == 2

        assert {item.session_id for item in results} == {
            first.session_id,
            second.session_id,
        }

        assert all(item.session_id != foreign.session_id for item in results)

        assert results[0].created_at >= results[1].created_at

        for item in results:
            assert item.is_current is False
            assert item.expires_at > item.created_at
            assert not hasattr(item, "refresh_token_hash")
            assert not hasattr(item, "token_hash")
            assert not hasattr(item, "access_token")
            assert not hasattr(item, "refresh_token")
            assert not hasattr(item, "user_id")


def test_recovery_excludes_inactive_sessions(
    db_session: Session,
) -> None:
    """Revoked and expired sessions are excluded from recovery."""
    create_account(db_session)

    active = login(db_session, max_active_sessions=3)
    revoked = login(db_session, max_active_sessions=3)
    expired = login(db_session, max_active_sessions=3)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=3,
    )

    with db_session.begin():
        revoked_session = db_session.get(
            LoginSession,
            revoked.session_id,
        )
        expired_session = db_session.get(
            LoginSession,
            expired.session_id,
        )

        assert revoked_session is not None
        assert expired_session is not None

        now = datetime.now(UTC)

        revoked_session.refresh_token_hash = None
        revoked_session.revoked_at = now
        revoked_session.revocation_reason = "logout"

        expired_session.created_at = now - timedelta(days=8)
        expired_session.expires_at = now - timedelta(days=1)

    with db_session.begin():
        results = list_session_recovery_sessions(
            db_session,
            recovery_token=recovery.token,
        )

        assert len(results) == 1
        assert results[0].session_id == active.session_id
        assert results[0].is_current is False


def test_valid_recovery_returns_empty_session_list(
    db_session: Session,
) -> None:
    """A valid recovery credential may have no active sessions left."""
    create_account(db_session)

    first = login(db_session, max_active_sessions=1)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=1,
    )

    with db_session.begin():
        stored = db_session.get(
            LoginSession,
            first.session_id,
        )

        assert stored is not None

        stored.refresh_token_hash = None
        stored.revoked_at = datetime.now(UTC)
        stored.revocation_reason = "logout"

    with db_session.begin():
        results = list_session_recovery_sessions(
            db_session,
            recovery_token=recovery.token,
        )

        assert results == []


@pytest.mark.parametrize(
    "recovery_token",
    [
        "",
        "   ",
        "invalid-token",
        "A" * 43,
    ],
)
def test_recovery_rejects_invalid_credentials(
    db_session: Session,
    recovery_token: str,
) -> None:
    """Invalid credentials cannot retrieve session information."""
    with pytest.raises(
        InvalidSessionRecoveryTokenError,
        match=r"Invalid session recovery credential\.",
    ):
        list_session_recovery_sessions(
            db_session,
            recovery_token=recovery_token,
        )


@pytest.mark.parametrize(
    "token_state",
    [
        "expired",
        "consumed",
        "revoked",
    ],
)
def test_recovery_rejects_unusable_credentials(
    db_session: Session,
    token_state: str,
) -> None:
    """Expired and terminal recovery credentials cannot be reused."""
    create_account(db_session)

    login(db_session, max_active_sessions=1)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=1,
    )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored is not None

        now = datetime.now(UTC)

        if token_state == "expired":
            stored.created_at = now - timedelta(minutes=10)
            stored.expires_at = now - timedelta(minutes=5)
        elif token_state == "consumed":
            stored.consumed_at = now
        else:
            stored.revoked_at = now

    with pytest.raises(
        InvalidSessionRecoveryTokenError,
        match=r"Invalid session recovery credential\.",
    ):
        list_session_recovery_sessions(
            db_session,
            recovery_token=recovery.token,
        )


@pytest.mark.parametrize(
    ("status", "password_reset_required"),
    [
        ("suspended", False),
        ("active", True),
    ],
)
def test_recovery_rejects_ineligible_accounts(
    db_session: Session,
    status: str,
    password_reset_required: bool,
) -> None:
    """Account eligibility is checked when recovery is used."""
    user_id = create_account(db_session)

    login(db_session, max_active_sessions=1)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=1,
    )

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        user.status = status
        user.password_reset_required = password_reset_required

    with pytest.raises(
        InvalidSessionRecoveryTokenError,
        match=r"Invalid session recovery credential\.",
    ):
        list_session_recovery_sessions(
            db_session,
            recovery_token=recovery.token,
        )


@pytest.mark.parametrize(
    "credential_type",
    [
        "access",
        "refresh",
        "unknown",
    ],
)
def test_recovery_rejects_other_credential_types(
    db_session: Session,
    credential_type: str,
) -> None:
    """Ordinary authentication credentials cannot authorize recovery."""
    create_account(db_session)

    original = login(db_session, max_active_sessions=1)

    issue_recovery(
        db_session,
        max_active_sessions=1,
    )

    if credential_type == "access":
        credential = original.access_token
    elif credential_type == "refresh":
        credential = original.refresh_token
    else:
        credential = generate_token()

    with pytest.raises(
        InvalidSessionRecoveryTokenError,
        match=r"Invalid session recovery credential\.",
    ):
        list_session_recovery_sessions(
            db_session,
            recovery_token=credential,
        )


def test_recovery_listing_preserves_credentials_and_sessions(
    db_session: Session,
) -> None:
    """Listing is repeatable and does not modify authentication state."""
    user_id = create_account(db_session)

    original = login(db_session, max_active_sessions=1)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=1,
    )

    with db_session.begin():
        stored_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        stored_session = db_session.get(
            LoginSession,
            original.session_id,
        )

        assert stored_token is not None
        assert stored_session is not None

        token_id = stored_token.id
        original_created_at = stored_token.created_at
        original_expiry = stored_token.expires_at

        original_session_expiry = stored_session.expires_at
        original_last_used_at = stored_session.last_used_at

    for _ in range(2):
        with db_session.begin():
            results = list_session_recovery_sessions(
                db_session,
                recovery_token=recovery.token,
            )

            assert len(results) == 1
            assert results[0].session_id == original.session_id

    with db_session.begin():
        stored_token = db_session.get(
            SessionRecoveryToken,
            token_id,
        )

        assert stored_token is not None
        assert stored_token.user_id == user_id
        assert stored_token.token_hash == hash_token(recovery.token)
        assert stored_token.created_at == original_created_at
        assert stored_token.expires_at == original_expiry
        assert stored_token.consumed_at is None
        assert stored_token.revoked_at is None

        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 1

        stored_session = sessions[0]

        assert stored_session.id == original.session_id
        assert stored_session.revoked_at is None
        assert stored_session.revocation_reason is None
        assert stored_session.expires_at == original_session_expiry
        assert stored_session.last_used_at == original_last_used_at
        assert stored_session.refresh_token_hash == hash_token(original.refresh_token)

        recovery_tokens = db_session.scalars(
            select(SessionRecoveryToken).where(SessionRecoveryToken.user_id == user_id)
        ).all()

        assert len(recovery_tokens) == 1
