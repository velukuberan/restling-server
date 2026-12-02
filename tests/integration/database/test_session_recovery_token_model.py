"""PostgreSQL integration tests for session-recovery credentials."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import SessionRecoveryToken, User
from restling_server.users.tokens import generate_token, hash_token


@pytest.fixture
def recovery_user_id(db_session: Session) -> UUID:
    """Create an account for session-recovery persistence tests."""
    email = "session-recovery@example.com"

    user = User(
        email=email,
        normalized_email=email,
        display_name="Session Recovery Test User",
        status="active",
        system_role="user",
        password_hash="test-password-hash",
    )

    db_session.add(user)
    db_session.flush()

    return user.id


def test_session_recovery_token_can_be_created(
    db_session: Session,
    recovery_user_id: UUID,
) -> None:
    """A restricted recovery credential can be persisted."""
    raw_token = generate_token()
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=hash_token(raw_token),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    db_session.add(recovery_token)
    db_session.flush()

    assert recovery_token.id.version == 7

    stored_token = db_session.scalar(
        select(SessionRecoveryToken).where(SessionRecoveryToken.id == recovery_token.id)
    )

    assert stored_token is not None
    assert stored_token.user_id == recovery_user_id
    assert stored_token.token_hash == hash_token(raw_token)
    assert stored_token.token_hash != raw_token
    assert stored_token.created_at == now
    assert stored_token.expires_at == now + timedelta(minutes=5)
    assert stored_token.consumed_at is None
    assert stored_token.revoked_at is None


def test_duplicate_recovery_token_hash_is_rejected(
    db_session: Session,
    recovery_user_id: UUID,
) -> None:
    """PostgreSQL enforces unique recovery credential hashes."""
    token_hash = hash_token(generate_token())
    now = datetime.now(UTC)

    first_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    db_session.add(first_token)
    db_session.flush()

    duplicate_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(duplicate_token)
            db_session.flush()


@pytest.mark.parametrize("token_hash", ["", "   "])
def test_empty_recovery_token_hash_is_rejected(
    db_session: Session,
    recovery_user_id: UUID,
    token_hash: str,
) -> None:
    """Recovery credentials must have a non-empty hash."""
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=token_hash,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(recovery_token)
            db_session.flush()


@pytest.mark.parametrize("expiry_seconds", [0, -1])
def test_invalid_recovery_token_expiry_is_rejected(
    db_session: Session,
    recovery_user_id: UUID,
    expiry_seconds: int,
) -> None:
    """Expiration must occur strictly after creation."""
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=hash_token(generate_token()),
        created_at=now,
        expires_at=now + timedelta(seconds=expiry_seconds),
    )

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(recovery_token)
            db_session.flush()


def test_recovery_token_cannot_be_consumed_and_revoked(
    db_session: Session,
    recovery_user_id: UUID,
) -> None:
    """Consumed and revoked states are mutually exclusive."""
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=hash_token(generate_token()),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        consumed_at=now + timedelta(seconds=30),
        revoked_at=now + timedelta(seconds=60),
    )

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(recovery_token)
            db_session.flush()


@pytest.mark.parametrize(
    ("is_consumed", "is_revoked"),
    [
        (True, False),
        (False, True),
    ],
)
def test_recovery_token_accepts_valid_terminal_state(
    db_session: Session,
    recovery_user_id: UUID,
    is_consumed: bool,
    is_revoked: bool,
) -> None:
    """Consumed or revoked credentials can be retained historically."""
    now = datetime.now(UTC)
    terminal_at = now + timedelta(seconds=30)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=hash_token(generate_token()),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        consumed_at=terminal_at if is_consumed else None,
        revoked_at=terminal_at if is_revoked else None,
    )

    db_session.add(recovery_token)
    db_session.flush()

    assert recovery_token.id.version == 7
    assert recovery_token.consumed_at == (terminal_at if is_consumed else None)
    assert recovery_token.revoked_at == (terminal_at if is_revoked else None)


def test_recovery_token_requires_existing_user(
    db_session: Session,
) -> None:
    """A recovery credential cannot reference a nonexistent account."""
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=uuid7(),
        token_hash=hash_token(generate_token()),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(recovery_token)
            db_session.flush()


def test_expired_recovery_token_can_be_retained(
    db_session: Session,
    recovery_user_id: UUID,
) -> None:
    """Expired credentials remain persistable for scheduled cleanup."""
    now = datetime.now(UTC)

    recovery_token = SessionRecoveryToken(
        user_id=recovery_user_id,
        token_hash=hash_token(generate_token()),
        created_at=now - timedelta(minutes=10),
        expires_at=now - timedelta(minutes=5),
    )

    db_session.add(recovery_token)
    db_session.flush()

    assert recovery_token.id.version == 7
    assert recovery_token.expires_at < now
    assert recovery_token.consumed_at is None
    assert recovery_token.revoked_at is None
