"""PostgreSQL integration tests for restricted session recovery."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, tzinfo
from queue import Queue
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import UUID

import pytest
from sqlalchemy import Connection, Engine, event, select, text
from sqlalchemy.orm import Mapper, Session
from uuid6 import uuid7

from restling_server.users import service as user_service
from restling_server.users.models import (
    AccessToken,
    AuditLog,
    LoginSession,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.service import (
    InvalidCredentialsError,
    InvalidSessionRecoveryTokenError,
    LoginResult,
    SessionLimitReachedError,
    SessionNotActiveError,
    SessionNotFoundError,
    SessionRecoveryResult,
    authenticate_access_token,
    complete_session_recovery,
    list_session_recovery_sessions,
    login_user,
    refresh_session,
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


def complete_recovery(
    session: Session,
    *,
    recovery_token: str,
    target_session_id: UUID,
    max_active_sessions: int = 2,
) -> LoginResult:
    """Complete recovery using the real application service."""
    return complete_session_recovery(
        session,
        recovery_token=recovery_token,
        target_session_id=target_session_id,
        access_token_expiry_minutes=15,
        refresh_session_expiry_days=7,
        max_active_sessions=max_active_sessions,
    )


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


def test_recovery_atomically_replaces_selected_session(
    db_session: Session,
) -> None:
    """Recovery replaces only the selected session and consumes its token."""
    user_id = create_account(db_session)

    unaffected = login(db_session)
    original = login(db_session)

    recovery = issue_recovery(db_session)

    replacement = complete_recovery(
        db_session,
        recovery_token=recovery.token,
        target_session_id=original.session_id,
    )

    assert replacement.session_id != original.session_id
    assert replacement.session_id != unaffected.session_id
    assert replacement.access_token != original.access_token
    assert replacement.refresh_token != original.refresh_token

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 3

        sessions_by_id = {item.id: item for item in sessions}

        revoked = sessions_by_id[original.session_id]
        remaining = sessions_by_id[unaffected.session_id]
        created = sessions_by_id[replacement.session_id]

        assert revoked.revoked_at is not None
        assert revoked.revocation_reason == "session_recovery"
        assert revoked.refresh_token_hash is None

        assert remaining.revoked_at is None
        assert remaining.refresh_token_hash == hash_token(unaffected.refresh_token)

        assert created.revoked_at is None
        assert created.refresh_token_hash == hash_token(replacement.refresh_token)

        assert {item.id for item in sessions if item.revoked_at is None} == {
            unaffected.session_id,
            replacement.session_id,
        }

        stored_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored_token is not None
        assert stored_token.user_id == user_id
        assert stored_token.consumed_at is not None
        assert stored_token.revoked_at is None
        assert stored_token.consumed_at == revoked.revoked_at

        access_tokens = db_session.scalars(
            select(AccessToken).where(AccessToken.session_id == replacement.session_id)
        ).all()

        assert len(access_tokens) == 1
        assert access_tokens[0].token_hash == hash_token(replacement.access_token)

        audit_events = db_session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.recovered",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == user_id
        assert audit_event.target_user_id == user_id

        assert audit_event.event_metadata == {
            "revoked_session_id": str(original.session_id),
            "replacement_session_id": str(replacement.session_id),
        }


def test_replacement_credentials_are_usable(
    db_session: Session,
) -> None:
    """Replacement credentials authenticate and refresh normally."""
    user_id = create_account(db_session)

    unaffected = login(db_session)
    original = login(db_session)

    recovery = issue_recovery(db_session)

    replacement = complete_recovery(
        db_session,
        recovery_token=recovery.token,
        target_session_id=original.session_id,
    )

    with db_session.begin():
        user = authenticate_access_token(
            db_session,
            access_token=replacement.access_token,
        )

        assert user.id == user_id

        user = authenticate_access_token(
            db_session,
            access_token=unaffected.access_token,
        )

        assert user.id == user_id

    with pytest.raises(InvalidCredentialsError):
        with db_session.begin():
            authenticate_access_token(
                db_session,
                access_token=original.access_token,
            )

    with pytest.raises(InvalidCredentialsError):
        refresh_session(
            db_session,
            refresh_token=original.refresh_token,
            access_token_expiry_minutes=15,
        )

    refreshed = refresh_session(
        db_session,
        refresh_token=replacement.refresh_token,
        access_token_expiry_minutes=15,
    )

    assert refreshed.session_id == replacement.session_id
    assert refreshed.refresh_token != replacement.refresh_token

    with db_session.begin():
        user = authenticate_access_token(
            db_session,
            access_token=refreshed.access_token,
        )

        assert user.id == user_id


def test_completed_recovery_credential_cannot_be_reused(
    db_session: Session,
) -> None:
    """A consumed recovery credential cannot authorize another replacement."""
    create_account(db_session)

    unaffected = login(db_session)
    original = login(db_session)

    recovery = issue_recovery(db_session)

    replacement = complete_recovery(
        db_session,
        recovery_token=recovery.token,
        target_session_id=original.session_id,
    )

    with pytest.raises(InvalidSessionRecoveryTokenError):
        complete_recovery(
            db_session,
            recovery_token=recovery.token,
            target_session_id=unaffected.session_id,
        )

    with db_session.begin():
        with pytest.raises(InvalidSessionRecoveryTokenError):
            list_session_recovery_sessions(
                db_session,
                recovery_token=recovery.token,
            )

        remaining = db_session.get(
            LoginSession,
            unaffected.session_id,
        )
        created = db_session.get(
            LoginSession,
            replacement.session_id,
        )

        assert remaining is not None
        assert created is not None
        assert remaining.revoked_at is None
        assert created.revoked_at is None


@pytest.mark.parametrize(
    "token_state",
    [
        "unknown",
        "expired",
        "consumed",
        "revoked",
        "access",
        "refresh",
    ],
)
def test_completion_rejects_invalid_credentials(
    db_session: Session,
    token_state: str,
) -> None:
    """Invalid recovery credentials cannot modify login sessions."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    recovery = issue_recovery(db_session)

    raw_token = recovery.token

    if token_state == "unknown":
        raw_token = generate_token()
    elif token_state == "access":
        raw_token = first.access_token
    elif token_state == "refresh":
        raw_token = first.refresh_token
    else:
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

    with pytest.raises(InvalidSessionRecoveryTokenError):
        complete_recovery(
            db_session,
            recovery_token=raw_token,
            target_session_id=first.session_id,
        )

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert {item.id for item in sessions} == {
            first.session_id,
            second.session_id,
        }

        assert all(item.revoked_at is None for item in sessions)

        assert (
            db_session.scalar(
                select(AuditLog).where(
                    AuditLog.target_user_id == user_id,
                    AuditLog.action == "user.session.recovered",
                )
            )
            is None
        )


@pytest.mark.parametrize(
    ("status", "password_reset_required"),
    [
        ("suspended", False),
        ("active", True),
    ],
)
def test_completion_rejects_ineligible_accounts(
    db_session: Session,
    status: str,
    password_reset_required: bool,
) -> None:
    """Recovery completion revalidates account eligibility."""
    user_id = create_account(db_session)

    original = login(db_session)
    login(db_session)

    recovery = issue_recovery(db_session)

    with db_session.begin():
        user = db_session.get(User, user_id)

        assert user is not None

        user.status = status
        user.password_reset_required = password_reset_required

    with pytest.raises(InvalidSessionRecoveryTokenError):
        complete_recovery(
            db_session,
            recovery_token=recovery.token,
            target_session_id=original.session_id,
        )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored is not None
        assert stored.consumed_at is None

        original_session = db_session.get(
            LoginSession,
            original.session_id,
        )

        assert original_session is not None
        assert original_session.revoked_at is None


@pytest.mark.parametrize(
    "target_type",
    ["unknown", "foreign"],
)
def test_completion_rejects_unowned_sessions(
    db_session: Session,
    target_type: str,
) -> None:
    """Recovery cannot revoke an unknown or another user's session."""
    user_id = create_account(db_session)

    first = login(db_session)
    second = login(db_session)

    foreign_email = "foreign-recovery@example.com"

    create_account(db_session, email=foreign_email)
    foreign = login(db_session, email=foreign_email)

    recovery = issue_recovery(db_session)

    if target_type == "unknown":
        target_session_id = uuid7()
    else:
        target_session_id = foreign.session_id

    with pytest.raises(SessionNotFoundError):
        complete_recovery(
            db_session,
            recovery_token=recovery.token,
            target_session_id=target_session_id,
        )

    with db_session.begin():
        stored = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored is not None
        assert stored.user_id == user_id
        assert stored.consumed_at is None

        for result in (first, second, foreign):
            existing = db_session.get(
                LoginSession,
                result.session_id,
            )

            assert existing is not None
            assert existing.revoked_at is None

    # The same recovery credential remains usable with a valid target.
    replacement = complete_recovery(
        db_session,
        recovery_token=recovery.token,
        target_session_id=first.session_id,
    )

    assert replacement.session_id != first.session_id


@pytest.mark.parametrize(
    "session_state",
    ["revoked", "expired"],
)
def test_completion_rejects_inactive_sessions(
    db_session: Session,
    session_state: str,
) -> None:
    """An inactive selected session cannot be replaced."""
    user_id = create_account(db_session)

    unaffected = login(db_session)
    original = login(db_session)

    recovery = issue_recovery(db_session)

    with db_session.begin():
        stored = db_session.get(
            LoginSession,
            original.session_id,
        )

        assert stored is not None

        now = datetime.now(UTC)

        if session_state == "revoked":
            stored.refresh_token_hash = None
            stored.revoked_at = now
            stored.revocation_reason = "logout"
        else:
            stored.created_at = now - timedelta(days=8)
            stored.expires_at = now - timedelta(days=1)

    with pytest.raises(SessionNotActiveError):
        complete_recovery(
            db_session,
            recovery_token=recovery.token,
            target_session_id=original.session_id,
        )

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        remaining = db_session.get(
            LoginSession,
            unaffected.session_id,
        )

        assert remaining is not None
        assert remaining.revoked_at is None

        stored = db_session.get(
            LoginSession,
            original.session_id,
        )

        assert stored is not None

        if session_state == "revoked":
            assert stored.revocation_reason == "logout"
        else:
            assert stored.revoked_at is None

        stored_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored_token is not None
        assert stored_token.consumed_at is None


def test_completion_respects_reduced_session_limit(
    db_session: Session,
) -> None:
    """Recovery cannot preserve more sessions than the current limit permits."""
    user_id = create_account(db_session)

    first = login(db_session, max_active_sessions=3)
    second = login(db_session, max_active_sessions=3)
    third = login(db_session, max_active_sessions=3)

    recovery = issue_recovery(
        db_session,
        max_active_sessions=3,
    )

    with pytest.raises(SessionLimitReachedError):
        complete_recovery(
            db_session,
            recovery_token=recovery.token,
            target_session_id=first.session_id,
            max_active_sessions=2,
        )

    with db_session.begin():
        sessions = db_session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert {item.id for item in sessions} == {
            first.session_id,
            second.session_id,
            third.session_id,
        }

        assert all(item.revoked_at is None for item in sessions)

        stored_token = db_session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored_token is not None
        assert stored_token.consumed_at is None


@pytest.mark.parametrize(
    "shared_credential",
    [True, False],
)
def test_concurrent_recovery_replaces_session_only_once(
    test_engine: Engine,
    shared_credential: bool,
) -> None:
    """Concurrent recovery attempts cannot replace one session twice."""
    with Session(test_engine) as session:
        user_id = create_account(session)

        unaffected = login(session)
        original = login(session)

        first_recovery = issue_recovery(session)

        if shared_credential:
            second_recovery = first_recovery
        else:
            second_recovery = issue_recovery(session)

    barrier = Barrier(3)

    def attempt_recovery(
        recovery_token: str,
    ) -> LoginResult | str:
        """Attempt recovery using an independent database session."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            try:
                return complete_recovery(
                    session,
                    recovery_token=recovery_token,
                    target_session_id=original.session_id,
                )
            except InvalidSessionRecoveryTokenError:
                return "invalid_recovery_token"
            except SessionNotActiveError:
                return "session_not_active"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(
            attempt_recovery,
            first_recovery.token,
        )
        second_future = executor.submit(
            attempt_recovery,
            second_recovery.token,
        )

        barrier.wait(timeout=10)

        results = [
            first_future.result(timeout=15),
            second_future.result(timeout=15),
        ]

    successes = [result for result in results if isinstance(result, LoginResult)]

    failures = [result for result in results if isinstance(result, str)]

    assert len(successes) == 1
    assert len(failures) == 1

    if shared_credential:
        assert failures == ["invalid_recovery_token"]
    else:
        assert failures == ["session_not_active"]

    replacement = successes[0]

    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 3

        active_sessions = [item for item in sessions if item.revoked_at is None]

        assert {item.id for item in active_sessions} == {
            unaffected.session_id,
            replacement.session_id,
        }

        revoked = session.get(
            LoginSession,
            original.session_id,
        )

        assert revoked is not None
        assert revoked.revoked_at is not None
        assert revoked.revocation_reason == "session_recovery"
        assert revoked.refresh_token_hash is None

        recovery_tokens = session.scalars(
            select(SessionRecoveryToken).where(SessionRecoveryToken.user_id == user_id)
        ).all()

        assert len(recovery_tokens) == (1 if shared_credential else 2)

        consumed = [item for item in recovery_tokens if item.consumed_at is not None]

        assert len(consumed) == 1

        assert all(item.revoked_at is None for item in recovery_tokens)

        access_tokens = session.scalars(
            select(AccessToken).where(AccessToken.session_id == replacement.session_id)
        ).all()

        assert len(access_tokens) == 1

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.recovered",
            )
        ).all()

        assert len(audit_events) == 1


def test_concurrent_login_and_recovery_respect_session_limit(
    test_engine: Engine,
) -> None:
    """A normal login cannot claim a slot during atomic replacement."""
    with Session(test_engine) as session:
        user_id = create_account(session)

        unaffected = login(session)
        original = login(session)

        recovery = issue_recovery(session)

    barrier = Barrier(3)

    def attempt_login() -> LoginResult | SessionRecoveryResult:
        """Attempt normal authentication concurrently with recovery."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            return login_user(
                session,
                email=EMAIL,
                password=PASSWORD,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=5,
            )

    def attempt_recovery() -> LoginResult:
        """Replace an existing session concurrently with login."""
        with Session(test_engine) as session:
            barrier.wait(timeout=10)

            return complete_recovery(
                session,
                recovery_token=recovery.token,
                target_session_id=original.session_id,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        login_future = executor.submit(attempt_login)
        recovery_future = executor.submit(attempt_recovery)

        barrier.wait(timeout=10)

        login_result = login_future.result(timeout=15)
        replacement = recovery_future.result(timeout=15)

    assert isinstance(login_result, SessionRecoveryResult)

    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 3

        assert {item.id for item in sessions if item.revoked_at is None} == {
            unaffected.session_id,
            replacement.session_id,
        }


@pytest.mark.parametrize(
    "failure_point",
    ["access_token", "audit_log"],
)
def test_recovery_rolls_back_on_persistence_failure(
    test_engine: Engine,
    failure_point: str,
) -> None:
    """Any persistence failure rolls back the entire recovery operation."""
    with Session(test_engine) as session:
        user_id = create_account(session)

        unaffected = login(session)
        original = login(session)

        recovery = issue_recovery(session)

    def reject_access_token_insert(
        _mapper: Mapper[AccessToken],
        _connection: Connection,
        _target: AccessToken,
    ) -> None:
        raise RuntimeError("Simulated recovery persistence failure")

    def reject_audit_log_insert(
        _mapper: Mapper[AuditLog],
        _connection: Connection,
        _target: AuditLog,
    ) -> None:
        raise RuntimeError("Simulated recovery persistence failure")

    if failure_point == "access_token":
        event.listen(
            AccessToken,
            "after_insert",
            reject_access_token_insert,
        )
    else:
        event.listen(
            AuditLog,
            "after_insert",
            reject_audit_log_insert,
        )

    try:
        with Session(test_engine) as session:
            with pytest.raises(
                RuntimeError,
                match="Simulated recovery persistence failure",
            ):
                complete_recovery(
                    session,
                    recovery_token=recovery.token,
                    target_session_id=original.session_id,
                )
    finally:
        if failure_point == "access_token":
            event.remove(
                AccessToken,
                "after_insert",
                reject_access_token_insert,
            )
        else:
            event.remove(
                AuditLog,
                "after_insert",
                reject_audit_log_insert,
            )

    # Verify the persisted state using a fresh database session.
    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        assert {item.id for item in sessions} == {
            unaffected.session_id,
            original.session_id,
        }

        assert all(item.revoked_at is None for item in sessions)

        restored = session.get(
            LoginSession,
            original.session_id,
        )

        assert restored is not None
        assert restored.refresh_token_hash == hash_token(original.refresh_token)
        assert restored.revocation_reason is None

        stored_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored_token is not None
        assert stored_token.consumed_at is None
        assert stored_token.revoked_at is None

        access_tokens = session.scalars(
            select(AccessToken)
            .join(
                LoginSession,
                LoginSession.id == AccessToken.session_id,
            )
            .where(LoginSession.user_id == user_id)
        ).all()

        assert {item.token_hash for item in access_tokens} == {
            hash_token(unaffected.access_token),
            hash_token(original.access_token),
        }

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.recovered",
            )
        ).all()

        assert audit_events == []

        user = authenticate_access_token(
            session,
            access_token=original.access_token,
        )

        assert user.id == user_id

    # A rolled-back recovery must remain retryable.
    with Session(test_engine) as session:
        replacement = complete_recovery(
            session,
            recovery_token=recovery.token,
            target_session_id=original.session_id,
        )

        assert replacement.session_id != original.session_id


def test_recovery_rejects_credential_expired_while_waiting_for_session_lock(
    test_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Recovery credentials must remain valid after session lock acquisition."""
    with Session(test_engine) as session:
        user_id = create_account(session)

        unaffected = login(session)
        original = login(session)

        recovery = issue_recovery(session)

        with session.begin():
            stored_token = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery.token)
                )
            )

            assert stored_token is not None

            expires_at = stored_token.expires_at

    credential_expired = Event()
    worker_pid: Queue[int] = Queue()

    class RecoveryClock:
        """Control the application clock during recovery."""

        @staticmethod
        def now(tz: tzinfo | None = None) -> datetime:
            if credential_expired.is_set():
                current = expires_at
            else:
                current = expires_at - timedelta(seconds=1)

            if tz is None:
                return current.replace(tzinfo=None)

            return current.astimezone(tz)

    def attempt_recovery() -> None:
        """Attempt recovery using an independent PostgreSQL connection."""
        with test_engine.connect() as connection:
            with connection.begin():
                pid = connection.scalar(text("SELECT pg_backend_pid()"))

                assert isinstance(pid, int)

            worker_pid.put(pid)

            with Session(bind=connection) as session:
                with pytest.raises(
                    InvalidSessionRecoveryTokenError,
                    match=r"Invalid session recovery credential\.",
                ):
                    complete_recovery(
                        session,
                        recovery_token=recovery.token,
                        target_session_id=original.session_id,
                    )

    with monkeypatch.context() as patch:
        patch.setattr(
            user_service,
            "datetime",
            RecoveryClock,
        )

        with ThreadPoolExecutor(max_workers=1) as executor:
            with Session(test_engine) as locking_session:
                with locking_session.begin():
                    # Hold the selected session lock before recovery starts.
                    target = locking_session.scalar(
                        select(LoginSession)
                        .where(LoginSession.id == original.session_id)
                        .with_for_update()
                    )

                    assert target is not None

                    blocker_pid = locking_session.scalar(
                        text("SELECT pg_backend_pid()")
                    )

                    assert isinstance(blocker_pid, int)

                    future = executor.submit(attempt_recovery)

                    recovery_pid = worker_pid.get(timeout=10)

                    deadline = monotonic() + 10

                    # Confirm PostgreSQL is actually blocking the worker.
                    while True:
                        blocked = locking_session.scalar(
                            text(
                                "SELECT :blocker_pid = "
                                "ANY(pg_blocking_pids(:recovery_pid))"
                            ),
                            {
                                "blocker_pid": blocker_pid,
                                "recovery_pid": recovery_pid,
                            },
                        )

                        if blocked is True:
                            break

                        if monotonic() >= deadline:
                            pytest.fail("Recovery did not wait for the session lock.")

                        sleep(0.01)

                    assert not future.done()

                    # Expire the credential while recovery is blocked.
                    credential_expired.set()

                # Exiting the transaction releases the session lock.

            future.result(timeout=15)

    # Verify that the rejected recovery changed no persisted state.
    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        assert {item.id for item in sessions} == {
            unaffected.session_id,
            original.session_id,
        }

        assert all(item.revoked_at is None for item in sessions)

        restored = session.get(
            LoginSession,
            original.session_id,
        )

        assert restored is not None
        assert restored.refresh_token_hash == hash_token(original.refresh_token)

        stored_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery.token)
            )
        )

        assert stored_token is not None
        assert stored_token.expires_at == expires_at
        assert stored_token.consumed_at is None
        assert stored_token.revoked_at is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.recovered",
            )
        ).all()

        assert audit_events == []
