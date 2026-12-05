"""PostgreSQL integration tests for user login."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from sqlalchemy import Connection, Engine, delete, event, select
from sqlalchemy.orm import Mapper, Session
from uuid6 import uuid7

from restling_server.users.models import (
    AccessToken,
    LoginSession,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.service import (
    InvalidCredentialsError,
    LoginResult,
    PasswordResetRequiredError,
    SessionRecoveryResult,
    login_user,
)
from restling_server.users.tokens import hash_token


def test_login_rejects_unknown_user(
    db_session: Session,
) -> None:
    """Unknown credentials must not establish a session."""
    with pytest.raises(InvalidCredentialsError):
        login_user(
            db_session,
            email="unknown-login@example.com",
            password="A secure test passphrase #8472",
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
            session_recovery_expiry_minutes=5,
        )


def test_login_rejects_incorrect_password(
    test_engine: Engine,
) -> None:
    """An existing account must reject incorrect credentials."""
    email = f"login-user-{uuid7().hex}@example.com"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Login Test User",
                status="active",
                system_role="user",
                password_hash=hash_password("My correct secure passphrase #8472"),
            )

            session.add(user)
            session.commit()

        with Session(test_engine) as session:
            with pytest.raises(InvalidCredentialsError):
                login_user(
                    session,
                    email=email,
                    password="An incorrect passphrase #9382",
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=2,
                    session_recovery_expiry_minutes=5,
                )

    finally:
        with test_engine.begin() as connection:
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


@pytest.mark.parametrize(
    (
        "status",
        "password_reset_required",
        "correct_password",
        "expected_error",
    ),
    [
        ("suspended", False, True, InvalidCredentialsError),
        ("suspended", False, False, InvalidCredentialsError),
        ("suspended", True, True, InvalidCredentialsError),
        ("suspended", True, False, InvalidCredentialsError),
        ("active", True, True, PasswordResetRequiredError),
        ("active", True, False, InvalidCredentialsError),
    ],
)
def test_login_rejects_ineligible_account(
    test_engine: Engine,
    status: str,
    password_reset_required: bool,
    correct_password: bool,
    expected_error: type[Exception],
) -> None:
    """Ineligible accounts cannot obtain authentication credentials."""
    email = f"ineligible-login-{uuid7().hex}@example.com"
    password = "My secure login passphrase #8472"

    attempted_password = (
        password if correct_password else "An incorrect passphrase #9382"
    )

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Ineligible Login User",
                status=status,
                system_role="user",
                password_hash=hash_password(password),
                password_reset_required=password_reset_required,
            )

            session.add(user)
            session.flush()

            user_id = user.id
            original_password_hash = user.password_hash
            original_updated_at = user.updated_at

            session.commit()

        with Session(test_engine) as session:
            with pytest.raises(expected_error):
                login_user(
                    session,
                    email=email,
                    password=attempted_password,
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=2,
                    session_recovery_expiry_minutes=5,
                )

            assert not session.in_transaction()

        with Session(test_engine) as session:
            stored_user = session.get(User, user_id)

            assert stored_user is not None
            assert stored_user.status == status
            assert stored_user.password_reset_required == password_reset_required
            assert stored_user.password_hash == original_password_hash
            assert stored_user.updated_at == original_updated_at

            login_sessions = session.scalars(
                select(LoginSession).where(
                    LoginSession.user_id == user_id,
                )
            ).all()

            assert login_sessions == []

            recovery_tokens = session.scalars(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id == user_id,
                )
            ).all()

            assert recovery_tokens == []

    finally:
        with test_engine.begin() as connection:
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_login_rejects_pending_account(
    test_engine: Engine,
) -> None:
    """Pending accounts cannot log in before activation."""
    email = f"pending-login-{uuid7().hex}@example.com"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Pending Login User",
                status="pending",
                system_role="user",
                password_hash=None,
            )

            session.add(user)
            session.commit()

        with Session(test_engine) as session:
            with pytest.raises(InvalidCredentialsError):
                login_user(
                    session,
                    email=email,
                    password="A secure test passphrase #8472",
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=2,
                    session_recovery_expiry_minutes=5,
                )

    finally:
        with test_engine.begin() as connection:
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_valid_credentials_create_session_and_tokens(
    test_engine: Engine,
) -> None:
    """Successful login persists hashes and returns raw credentials."""
    email = f"successful-login-{uuid7().hex}@example.com"
    password = "A secure login passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Successful Login User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        with Session(test_engine) as session:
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

        assert result.access_token != result.refresh_token

        with Session(test_engine) as session:
            login_session = session.get(LoginSession, result.session_id)

            assert login_session is not None
            assert login_session.user_id == user_id
            assert login_session.revoked_at is None
            assert login_session.refresh_token_hash == hash_token(result.refresh_token)
            assert login_session.expires_at == result.session_expires_at

            access_token = session.scalar(
                select(AccessToken).where(AccessToken.session_id == result.session_id)
            )

            assert access_token is not None
            assert access_token.token_hash == hash_token(result.access_token)
            assert access_token.expires_at == (result.access_token_expires_at)
            assert (
                session.scalar(
                    select(SessionRecoveryToken).where(
                        SessionRecoveryToken.user_id == user_id
                    )
                )
                is None
            )

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)
            session_ids = select(LoginSession.id).where(
                LoginSession.user_id.in_(user_ids)
            )

            connection.execute(
                delete(AccessToken).where(AccessToken.session_id.in_(session_ids))
            )
            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_login_issues_recovery_when_session_limit_reached(
    test_engine: Engine,
) -> None:
    """A third login cannot replace two existing active sessions."""
    email = f"session-limit-{uuid7().hex}@example.com"
    password = "My secure session passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Session Limit User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        logins: list[LoginResult] = []

        for _ in range(2):
            with Session(test_engine) as session:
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
                logins.append(result)

        assert logins[0].session_id != logins[1].session_id

        before = datetime.now(UTC)
        with Session(test_engine) as session:
            recovery = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=7,
            )
        after = datetime.now(UTC)

        assert isinstance(recovery, SessionRecoveryResult)
        assert recovery.token
        assert recovery.expires_in == 420
        assert recovery.token not in repr(recovery)

        with Session(test_engine) as session:
            stored_sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()
            assert len(stored_sessions) == 2
            by_id = {item.id: item for item in stored_sessions}
            assert set(by_id) == {item.session_id for item in logins}

            for login in logins:
                stored = by_id[login.session_id]
                assert stored.revoked_at is None
                assert stored.revocation_reason is None
                assert stored.refresh_token_hash == hash_token(login.refresh_token)
                assert stored.expires_at == login.session_expires_at

            access_tokens = session.scalars(
                select(AccessToken).where(AccessToken.session_id.in_(list(by_id)))
            ).all()
            assert len(access_tokens) == 2
            assert {item.token_hash for item in access_tokens} == {
                hash_token(login.access_token) for login in logins
            }
            assert all(
                recovery.token not in (login.access_token, login.refresh_token)
                for login in logins
            )

            tokens = session.scalars(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id == user_id
                )
            ).all()
            assert len(tokens) == 1
            token = tokens[0]
            assert token.token_hash == hash_token(recovery.token)
            assert token.token_hash != recovery.token
            assert before <= token.created_at <= after
            assert token.expires_at == token.created_at + timedelta(minutes=7)
            assert token.consumed_at is None
            assert token.revoked_at is None

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


@pytest.mark.parametrize("session_state", ["expired", "revoked"])
def test_login_ignores_inactive_sessions(
    test_engine: Engine,
    session_state: str,
) -> None:
    """Expired and revoked sessions do not count toward the limit."""
    email = f"inactive-session-{uuid7().hex}@example.com"
    password = "A secure session passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Inactive Session User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        with Session(test_engine) as session:
            first = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
                session_recovery_expiry_minutes=5,
            )

            assert isinstance(first, LoginResult)

        with Session(test_engine) as session:
            stored = session.get(LoginSession, first.session_id)
            assert stored is not None

            now = datetime.now(UTC)

            if session_state == "expired":
                # Simulate a session created in the past
                # whose valid expiration has already passed.
                stored.created_at = now - timedelta(days=8)
                stored.expires_at = now - timedelta(days=1)
            else:
                stored.refresh_token_hash = None
                stored.revoked_at = now
                stored.revocation_reason = "logout"

            session.commit()

        with Session(test_engine) as session:
            second = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
                session_recovery_expiry_minutes=5,
            )

            assert isinstance(second, LoginResult)

        assert second.session_id != first.session_id

        with Session(test_engine) as session:
            sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            assert len(sessions) == 2

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_concurrent_logins_respect_session_limit(
    test_engine: Engine,
) -> None:
    """Concurrent logins cannot exceed the active-session limit."""
    email = f"concurrent-login-{uuid7().hex}@example.com"
    password = "My secure concurrent passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Concurrent Login User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        barrier = Barrier(3)

        def attempt_login() -> LoginResult | SessionRecoveryResult:
            # Each thread owns its own SQLAlchemy session.
            with Session(test_engine) as session:
                barrier.wait(timeout=10)
                return login_user(
                    session,
                    email=email,
                    password=password,
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=1,
                    session_recovery_expiry_minutes=5,
                )

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(attempt_login) for _ in range(2)]

            # Release both workers at approximately the same time.
            barrier.wait(timeout=10)

            results = [future.result(timeout=15) for future in futures]

        logins = [result for result in results if isinstance(result, LoginResult)]
        recoveries = [
            result for result in results if isinstance(result, SessionRecoveryResult)
        ]
        assert len(logins) == 1
        assert len(recoveries) == 1

        with Session(test_engine) as session:
            stored_sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            assert len(stored_sessions) == 1
            assert stored_sessions[0].revoked_at is None
            assert stored_sessions[0].id == logins[0].session_id
            access_tokens = session.scalars(
                select(AccessToken).where(
                    AccessToken.session_id == logins[0].session_id
                )
            ).all()
            assert len(access_tokens) == 1
            assert access_tokens[0].token_hash == hash_token(logins[0].access_token)
            tokens = session.scalars(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id == user_id
                )
            ).all()
            assert len(tokens) == 1
            assert tokens[0].token_hash == hash_token(recoveries[0].token)
            assert tokens[0].consumed_at is None
            assert tokens[0].revoked_at is None

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_login_rolls_back_when_access_token_insert_fails(
    test_engine: Engine,
) -> None:
    """Failed token persistence rolls back the login session."""
    email = f"rollback-login-{uuid7().hex}@example.com"
    password = "A secure rollback passphrase #8472"

    with Session(test_engine) as session:
        user = User(
            email=email,
            normalized_email=email,
            display_name="Rollback Login User",
            status="active",
            system_role="user",
            password_hash=hash_password(password),
        )
        session.add(user)
        session.commit()
        user_id = user.id

    def reject_access_token_insert(
        _mapper: Mapper[AccessToken],
        _connection: Connection,
        _target: AccessToken,
    ) -> None:
        raise RuntimeError("Simulated access-token persistence failure")

    try:
        event.listen(
            AccessToken,
            "before_insert",
            reject_access_token_insert,
        )

        try:
            with Session(test_engine) as session:
                with pytest.raises(
                    RuntimeError,
                    match="Simulated access-token persistence failure",
                ):
                    login_user(
                        session,
                        email=email,
                        password=password,
                        access_token_expiry_minutes=15,
                        refresh_session_expiry_days=7,
                        max_active_sessions=2,
                        session_recovery_expiry_minutes=5,
                    )
        finally:
            event.remove(
                AccessToken,
                "before_insert",
                reject_access_token_insert,
            )

        with Session(test_engine) as session:
            stored_sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()

            assert stored_sessions == []

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_login_normalizes_internationalized_email(
    test_engine: Engine,
) -> None:
    """Equivalent internationalized domains identify the same account."""
    username = f"idn-login-{uuid7().hex}"
    email = f"{username}@bücher.de"
    login_email = f"{username}@xn--bcher-kva.de"
    password = "A secure internationalized passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Internationalized Login User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()

        with Session(test_engine) as session:
            result = login_user(
                session,
                email=login_email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=5,
            )

            assert isinstance(result, LoginResult)

        assert result.session_id is not None

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)

            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(
                        select(User.id).where(User.normalized_email == email)
                    )
                )
            )
            connection.execute(delete(User).where(User.normalized_email == email))


@pytest.mark.parametrize(
    "email",
    [
        "",
        "   ",
        "not-an-email",
        "user@",
        "@example.com",
    ],
)
def test_login_rejects_malformed_email(
    db_session: Session,
    email: str,
) -> None:
    """Malformed email addresses produce a generic login error."""
    with pytest.raises(
        InvalidCredentialsError,
        match="Invalid email address or password",
    ):
        login_user(
            db_session,
            email=email,
            password="A secure test passphrase #8472",
            access_token_expiry_minutes=15,
            refresh_session_expiry_days=7,
            max_active_sessions=2,
            session_recovery_expiry_minutes=5,
        )


@pytest.mark.parametrize(
    ("rejection", "expected_error"),
    [
        ("incorrect_password", InvalidCredentialsError),
        ("suspended", InvalidCredentialsError),
        ("forced_reset", PasswordResetRequiredError),
    ],
)
def test_ineligible_login_at_session_limit_does_not_issue_recovery(
    test_engine: Engine,
    rejection: str,
    expected_error: type[Exception],
) -> None:
    """Only eligible accounts with correct credentials may obtain recovery."""
    email = f"recovery-rejected-{uuid7().hex}@example.com"
    password = "A secure recovery rejection passphrase #8472"

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Rejection User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        with Session(test_engine) as session:
            original = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
                session_recovery_expiry_minutes=5,
            )
            assert isinstance(original, LoginResult)

        with Session(test_engine) as session:
            user = session.get(User, user_id)
            assert user is not None
            if rejection == "suspended":
                user.status = "suspended"
            elif rejection == "forced_reset":
                user.password_reset_required = True
            session.commit()

        with Session(test_engine) as session:
            with pytest.raises(expected_error):
                login_user(
                    session,
                    email=email,
                    password=(
                        "An incorrect passphrase #9382"
                        if rejection == "incorrect_password"
                        else password
                    ),
                    access_token_expiry_minutes=15,
                    refresh_session_expiry_days=7,
                    max_active_sessions=1,
                    session_recovery_expiry_minutes=5,
                )

        with Session(test_engine) as session:
            assert (
                session.scalar(
                    select(SessionRecoveryToken).where(
                        SessionRecoveryToken.user_id == user_id
                    )
                )
                is None
            )
            sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()
            assert len(sessions) == 1
            assert sessions[0].id == original.session_id
            assert sessions[0].revoked_at is None
            assert sessions[0].refresh_token_hash == hash_token(original.refresh_token)

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(user_ids)
                )
            )
            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(delete(User).where(User.normalized_email == email))


def test_recovery_issuance_rolls_back_on_persistence_failure(
    test_engine: Engine,
) -> None:
    """A failed recovery insert cannot change existing login credentials."""
    email = f"recovery-rollback-{uuid7().hex}@example.com"
    password = "A secure recovery rollback passphrase #8472"

    def reject_recovery_insert(
        _mapper: Mapper[SessionRecoveryToken],
        _connection: Connection,
        _target: SessionRecoveryToken,
    ) -> None:
        raise RuntimeError("Simulated recovery-token persistence failure")

    try:
        with Session(test_engine) as session:
            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Rollback User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
            session.add(user)
            session.commit()
            user_id = user.id

        with Session(test_engine) as session:
            original = login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=1,
                session_recovery_expiry_minutes=5,
            )
            assert isinstance(original, LoginResult)

        event.listen(SessionRecoveryToken, "after_insert", reject_recovery_insert)
        try:
            with Session(test_engine) as session:
                with pytest.raises(
                    RuntimeError, match="Simulated recovery-token persistence failure"
                ):
                    login_user(
                        session,
                        email=email,
                        password=password,
                        access_token_expiry_minutes=15,
                        refresh_session_expiry_days=7,
                        max_active_sessions=1,
                        session_recovery_expiry_minutes=5,
                    )
        finally:
            event.remove(SessionRecoveryToken, "after_insert", reject_recovery_insert)

        with Session(test_engine) as session:
            assert (
                session.scalar(
                    select(SessionRecoveryToken).where(
                        SessionRecoveryToken.user_id == user_id
                    )
                )
                is None
            )
            sessions = session.scalars(
                select(LoginSession).where(LoginSession.user_id == user_id)
            ).all()
            assert len(sessions) == 1
            assert sessions[0].id == original.session_id
            assert sessions[0].revoked_at is None
            assert sessions[0].refresh_token_hash == hash_token(original.refresh_token)
            access_tokens = session.scalars(
                select(AccessToken).where(AccessToken.session_id == original.session_id)
            ).all()
            assert len(access_tokens) == 1
            assert access_tokens[0].token_hash == hash_token(original.access_token)

    finally:
        with test_engine.begin() as connection:
            user_ids = select(User.id).where(User.normalized_email == email)
            connection.execute(
                delete(SessionRecoveryToken).where(
                    SessionRecoveryToken.user_id.in_(user_ids)
                )
            )
            connection.execute(
                delete(LoginSession).where(LoginSession.user_id.in_(user_ids))
            )
            connection.execute(delete(User).where(User.normalized_email == email))


@pytest.mark.parametrize("account_exists", [False, True])
@pytest.mark.parametrize("matches_dummy", [False, True])
def test_login_performs_dummy_verification_without_authenticating(
    test_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    account_exists: bool,
    matches_dummy: bool,
) -> None:
    """Even a matching dummy password cannot issue credentials or change audits."""
    from argon2 import PasswordHasher

    from restling_server.users.models import AuditLog
    from restling_server.users.passwords import (
        _DUMMY_PASSWORD_HASH,  # pyright: ignore[reportPrivateUsage]
    )

    email = "dummy-login@example.com"
    password = (
        "Restling synthetic dummy password #8472"
        if matches_dummy
        else "An incorrect dummy password"
    )
    with Session(test_engine) as session:
        with session.begin():
            target_id = None
            if account_exists:
                user = User(
                    email=email,
                    normalized_email=email,
                    display_name="Pending Dummy Login User",
                    status="pending",
                    system_role="user",
                    password_hash=None,
                )
                session.add(user)
                session.flush()
                target_id = user.id

        calls: list[str | bytes] = []
        original_verify = PasswordHasher.verify

        def record_verify(
            hasher: PasswordHasher, encoded: str | bytes, candidate: str | bytes
        ) -> bool:
            calls.append(encoded)
            return original_verify(hasher, encoded, candidate)

        monkeypatch.setattr(PasswordHasher, "verify", record_verify)

        with pytest.raises(
            InvalidCredentialsError, match="Invalid email address or password."
        ):
            login_user(
                session,
                email=email,
                password=password,
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=5,
            )

        assert calls == [_DUMMY_PASSWORD_HASH]
        assert not session.in_transaction()

    with Session(test_engine) as session:
        assert session.scalars(select(LoginSession)).all() == []
        assert session.scalars(select(AccessToken)).all() == []
        assert session.scalars(select(SessionRecoveryToken)).all() == []
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 1
        assert audits[0].action == "user.login.failed"
        assert audits[0].actor_user_id is None
        assert audits[0].target_user_id == target_id
        assert audits[0].event_metadata == {"reason": "invalid_credentials"}


@pytest.mark.parametrize("correct_password", [False, True])
def test_login_with_stored_hash_verifies_only_real_password(
    test_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    correct_password: bool,
) -> None:
    """Accounts with a stored hash perform exactly one actual verification."""
    from argon2 import PasswordHasher

    email = "real-login@example.com"
    password = "A secure real login password #8472"
    stored_hash = hash_password(password)
    with Session(test_engine) as session:
        with session.begin():
            session.add(
                User(
                    email=email,
                    normalized_email=email,
                    display_name="Real Login User",
                    status="active",
                    system_role="user",
                    password_hash=stored_hash,
                )
            )

        calls: list[str | bytes] = []
        original_verify = PasswordHasher.verify

        def record_verify(
            hasher: PasswordHasher, encoded: str | bytes, candidate: str | bytes
        ) -> bool:
            calls.append(encoded)
            return original_verify(hasher, encoded, candidate)

        monkeypatch.setattr(PasswordHasher, "verify", record_verify)

        def attempt_login() -> LoginResult | SessionRecoveryResult:
            return login_user(
                session,
                email=email,
                password=password if correct_password else "Wrong login password",
                access_token_expiry_minutes=15,
                refresh_session_expiry_days=7,
                max_active_sessions=2,
                session_recovery_expiry_minutes=5,
            )

        if correct_password:
            assert isinstance(attempt_login(), LoginResult)
        else:
            with pytest.raises(InvalidCredentialsError):
                attempt_login()

        assert calls == [stored_hash]
