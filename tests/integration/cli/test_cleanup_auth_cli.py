"""PostgreSQL integration tests for complete authentication maintenance."""

import sys
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import Engine, event, select
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.core.config import Settings
from restling_server.users import cli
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
from restling_server.users.tokens import generate_token, hash_token


def configure_cli(monkeypatch: pytest.MonkeyPatch, test_engine: Engine) -> None:
    """Redirect CLI infrastructure to the isolated PostgreSQL database."""
    settings = Settings.model_validate(
        {
            "postgres_user": "test_user",
            "postgres_password": "test_password",
            "postgres_db": "test_db",
            "RESTLING_ONE_TIME_TOKEN_RETENTION_DAYS": 10,
            "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS": 20,
            "RESTLING_EXPIRED_ACCESS_TOKEN_RETENTION_HOURS": 3,
            "RESTLING_SESSION_HISTORY_RETENTION_DAYS": 40,
            "RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS": 7200,
            "RESTLING_AUDIT_LOG_RETENTION_DAYS": 90,
        }
    )
    monkeypatch.setattr(sys, "argv", ["restling-admin", "cleanup-auth"])
    monkeypatch.setattr(cli, "Settings", lambda: settings)

    def use_test_engine(_settings: object) -> Engine:
        return test_engine

    monkeypatch.setattr(cli, "create_database_engine", use_test_engine)


def create_user(session: Session) -> UUID:
    """Insert a user in the caller's transaction."""
    email = f"maintenance-{uuid7().hex}@example.com"
    user = User(
        email=email,
        normalized_email=email,
        display_name="Maintenance Test User",
        status="active",
        system_role="user",
        password_hash="test-password-hash",
    )
    session.add(user)
    session.flush()
    return user.id


def token_hash() -> str:
    """Generate a unique credential digest for persistence tests."""
    return hash_token(generate_token())


def seed_complete_workflow(test_engine: Engine, now: datetime) -> dict[str, UUID]:
    """Persist eligible and retained records for every maintenance category."""
    with Session(test_engine) as session:
        with session.begin():
            user_id = create_user(session)
            old_session = LoginSession(
                user_id=user_id,
                refresh_token_hash=token_hash(),
                created_at=now - timedelta(days=52),
                expires_at=now - timedelta(days=45),
            )
            recent_session = LoginSession(
                user_id=user_id,
                refresh_token_hash=token_hash(),
                created_at=now - timedelta(days=42),
                expires_at=now - timedelta(days=35),
            )
            active_session = LoginSession(
                user_id=user_id,
                refresh_token_hash=token_hash(),
                created_at=now - timedelta(days=1),
                expires_at=now + timedelta(days=6),
            )
            session.add_all([old_session, recent_session, active_session])
            session.flush()

            records = {
                "old_one_time": OneTimeToken(
                    user_id=user_id,
                    purpose="password_reset",
                    token_hash=token_hash(),
                    created_at=now - timedelta(days=12),
                    expires_at=now - timedelta(days=11),
                ),
                "recent_one_time": OneTimeToken(
                    user_id=user_id,
                    purpose="password_reset",
                    token_hash=token_hash(),
                    created_at=now - timedelta(days=10),
                    expires_at=now - timedelta(days=9),
                ),
                "valid_one_time": OneTimeToken(
                    user_id=user_id,
                    purpose="password_reset",
                    token_hash=token_hash(),
                    created_at=now,
                    expires_at=now + timedelta(minutes=30),
                ),
                "old_recovery": SessionRecoveryToken(
                    user_id=user_id,
                    token_hash=token_hash(),
                    created_at=now - timedelta(days=22),
                    expires_at=now - timedelta(days=21),
                ),
                "recent_recovery": SessionRecoveryToken(
                    user_id=user_id,
                    token_hash=token_hash(),
                    created_at=now - timedelta(days=20),
                    expires_at=now - timedelta(days=19),
                ),
                "valid_recovery": SessionRecoveryToken(
                    user_id=user_id,
                    token_hash=token_hash(),
                    created_at=now,
                    expires_at=now + timedelta(minutes=5),
                ),
                "old_access": AccessToken(
                    session_id=active_session.id,
                    token_hash=token_hash(),
                    created_at=now - timedelta(hours=5),
                    expires_at=now - timedelta(hours=4),
                ),
                "recent_access": AccessToken(
                    session_id=active_session.id,
                    token_hash=token_hash(),
                    created_at=now - timedelta(hours=3),
                    expires_at=now - timedelta(hours=2),
                ),
                "valid_access": AccessToken(
                    session_id=active_session.id,
                    token_hash=token_hash(),
                    created_at=now,
                    expires_at=now + timedelta(minutes=15),
                ),
                "old_history": RefreshTokenHistory(
                    session_id=old_session.id,
                    token_hash=token_hash(),
                    used_at=now - timedelta(days=46),
                ),
                "recent_history": RefreshTokenHistory(
                    session_id=recent_session.id,
                    token_hash=token_hash(),
                    used_at=now - timedelta(days=36),
                ),
                "active_history": RefreshTokenHistory(
                    session_id=active_session.id,
                    token_hash=token_hash(),
                    used_at=now - timedelta(hours=6),
                ),
                "old_password_attempt": PasswordResetAttempt(
                    email_key=hash_token("maintenance@example.com"),
                    source_ip="192.0.2.10",
                    created_at=now - timedelta(hours=3),
                ),
                "recent_password_attempt": PasswordResetAttempt(
                    email_key=hash_token("maintenance@example.com"),
                    source_ip="192.0.2.10",
                    created_at=now - timedelta(minutes=90),
                ),
                "old_delivery": EmailChangeDeliveryAttempt(
                    user_id=user_id,
                    created_at=now - timedelta(hours=2),
                ),
                "recent_delivery": EmailChangeDeliveryAttempt(
                    user_id=user_id,
                    created_at=now - timedelta(minutes=30),
                ),
                "old_audit": AuditLog(
                    actor_user_id=user_id,
                    action="maintenance.test",
                    created_at=now - timedelta(days=91),
                ),
                "recent_audit": AuditLog(
                    actor_user_id=user_id,
                    action="maintenance.test",
                    created_at=now - timedelta(days=89),
                    event_metadata={"preserve": True},
                ),
            }
            session.add_all(records.values())
            session.flush()
            ids = {name: record.id for name, record in records.items()}
            ids.update(
                user=user_id,
                old_session=old_session.id,
                recent_session=recent_session.id,
                active_session=active_session.id,
            )
    return ids


def assert_retained_records(test_engine: Engine, ids: dict[str, UUID]) -> None:
    """Verify exact surviving records, including dependent replay history."""
    with Session(test_engine) as session:
        assert set(session.scalars(select(User.id))) == {ids["user"]}
        assert set(session.scalars(select(OneTimeToken.id))) == {
            ids["recent_one_time"],
            ids["valid_one_time"],
        }
        assert set(session.scalars(select(SessionRecoveryToken.id))) == {
            ids["recent_recovery"],
            ids["valid_recovery"],
        }
        assert set(session.scalars(select(AccessToken.id))) == {
            ids["recent_access"],
            ids["valid_access"],
        }
        assert set(session.scalars(select(LoginSession.id))) == {
            ids["recent_session"],
            ids["active_session"],
        }
        assert set(session.scalars(select(RefreshTokenHistory.id))) == {
            ids["recent_history"],
            ids["active_history"],
        }
        assert set(session.scalars(select(PasswordResetAttempt.id))) == {
            ids["recent_password_attempt"]
        }
        assert set(session.scalars(select(EmailChangeDeliveryAttempt.id))) == {
            ids["recent_delivery"]
        }
        assert set(session.scalars(select(AuditLog.id))) == {ids["recent_audit"]}
        audit = session.get(AuditLog, ids["recent_audit"])
        assert audit is not None
        assert audit.event_metadata == {"preserve": True}
        assert audit.actor_user_id == ids["user"]


def assert_counts(
    capsys: pytest.CaptureFixture[str],
    *,
    one_time: int = 0,
    recovery: int = 0,
    access: int = 0,
    sessions: int = 0,
    password_attempts: int = 0,
    delivery_attempts: int = 0,
    audits: int = 0,
) -> None:
    """Verify the complete successful CLI report without ambiguous substrings."""
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        f"One-time tokens deleted: {one_time}",
        f"Session-recovery tokens deleted: {recovery}",
        f"Expired access tokens deleted: {access}",
        f"Inactive sessions deleted: {sessions}",
        f"Password-recovery attempts deleted: {password_attempts}",
        f"Email-change delivery attempts deleted: {delivery_attempts}",
        f"Audit logs deleted: {audits}",
    ]


def test_cleanup_auth_cli_runs_all_operations_and_is_repeatable(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_engine: Engine,
) -> None:
    """Apply all retention policies and preserve unrelated or usable records."""
    ids = seed_complete_workflow(test_engine, datetime.now(UTC))
    configure_cli(monkeypatch, test_engine)

    cli.main()

    assert_counts(
        capsys,
        one_time=1,
        recovery=1,
        access=1,
        sessions=1,
        password_attempts=1,
        delivery_attempts=1,
        audits=1,
    )
    assert_retained_records(test_engine, ids)

    cli.main()

    assert_counts(capsys)
    assert_retained_records(test_engine, ids)


def test_cleanup_auth_cli_drains_multiple_delivery_and_audit_batches(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_engine: Engine,
) -> None:
    """Drain more than one batch of each new cleanup category."""
    now = datetime.now(UTC)
    with Session(test_engine) as session:
        with session.begin():
            user_id = create_user(session)
            session.add_all(
                [
                    EmailChangeDeliveryAttempt(
                        user_id=user_id,
                        created_at=now - timedelta(hours=2),
                    )
                    for _ in range(1001)
                ]
            )
            session.add_all(
                [
                    AuditLog(
                        actor_user_id=user_id,
                        action="maintenance.test",
                        created_at=now - timedelta(days=91),
                    )
                    for _ in range(2000)
                ]
            )
            recent_delivery = EmailChangeDeliveryAttempt(
                user_id=user_id,
                created_at=now,
            )
            recent_audit = AuditLog(
                actor_user_id=user_id,
                action="maintenance.test",
                created_at=now,
            )
            session.add_all([recent_delivery, recent_audit])
            session.flush()
            delivery_id = recent_delivery.id
            audit_id = recent_audit.id

    configure_cli(monkeypatch, test_engine)
    cli.main()

    assert_counts(capsys, delivery_attempts=1001, audits=2000)
    with Session(test_engine) as session:
        assert set(session.scalars(select(EmailChangeDeliveryAttempt.id))) == {
            delivery_id
        }
        assert set(session.scalars(select(AuditLog.id))) == {audit_id}
        assert session.get(User, user_id) is not None

    cli.main()
    assert_counts(capsys)


def test_cleanup_auth_cli_resumes_after_partial_database_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_engine: Engine,
) -> None:
    """Preserve committed batches when a later audit deletion fails."""
    ids = seed_complete_workflow(test_engine, datetime.now(UTC))
    configure_cli(monkeypatch, test_engine)

    # The first audit batch commits; the second fails during DELETE.
    with Session(test_engine) as session:
        with session.begin():
            session.add_all(
                [
                    AuditLog(
                        actor_user_id=ids["user"],
                        action="maintenance.test",
                        created_at=datetime.now(UTC) - timedelta(days=92),
                    )
                    for _ in range(1000)
                ]
            )

    audit_deletes = 0

    def simulate_database_failure(
        connection: Connection,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: Any,
        executemany: bool,
    ) -> None:
        nonlocal audit_deletes
        if statement.startswith("DELETE FROM audit_logs"):
            audit_deletes += 1
            if audit_deletes == 2:
                raise SQLAlchemyError("Sensitive simulated database failure")

    event.listen(test_engine, "before_cursor_execute", simulate_database_failure)
    try:
        with pytest.raises(SystemExit) as exc_info:
            cli.main()
        assert exc_info.value.code == 2
    finally:
        event.remove(test_engine, "before_cursor_execute", simulate_database_failure)

    assert audit_deletes == 2
    captured = capsys.readouterr()
    assert "Database operation failed" in captured.err
    assert "Sensitive simulated database failure" not in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""

    with Session(test_engine) as session:
        assert session.get(OneTimeToken, ids["old_one_time"]) is None
        assert session.get(SessionRecoveryToken, ids["old_recovery"]) is None
        assert session.get(AccessToken, ids["old_access"]) is None
        assert session.get(LoginSession, ids["old_session"]) is None
        assert session.get(RefreshTokenHistory, ids["old_history"]) is None
        assert session.get(PasswordResetAttempt, ids["old_password_attempt"]) is None
        assert session.get(EmailChangeDeliveryAttempt, ids["old_delivery"]) is None
        assert set(session.scalars(select(AuditLog.id))) == {
            ids["old_audit"],
            ids["recent_audit"],
        }

    cli.main()

    assert_counts(capsys, audits=1)
    assert_retained_records(test_engine, ids)

    cli.main()
    assert_counts(capsys)
