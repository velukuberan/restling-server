"""PostgreSQL integration tests for CLI session-recovery token cleanup."""

import sys
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.core.config import Settings
from restling_server.users import cli
from restling_server.users.models import SessionRecoveryToken, User
from restling_server.users.tokens import generate_token, hash_token


@pytest.mark.parametrize("retention_days", [10, 30])
def test_cleanup_auth_cli_honors_session_recovery_token_retention(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_engine: Engine,
    retention_days: int,
) -> None:
    """Remove terminal history past configured retention, preserving usable tokens."""
    now = datetime.now(UTC)
    old = now - timedelta(days=retention_days + 1)
    recent = now - timedelta(days=retention_days - 1)

    cases = [
        (old, old, None, True),
        (old, None, old, True),
        (old, None, None, True),
        (recent, recent, None, False),
        (recent, None, recent, False),
        (recent, None, None, False),
        (now + timedelta(minutes=5), None, None, False),
    ]
    retained_hashes: set[str] = set()

    with Session(test_engine) as session:
        with session.begin():
            email = f"cli-recovery-cleanup-{uuid7().hex}@example.com"
            user = User(
                email=email,
                normalized_email=email,
                display_name="CLI Recovery Cleanup User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )
            session.add(user)
            session.flush()
            user_id = user.id

            for expires_at, consumed_at, revoked_at, should_delete in cases:
                token_hash = hash_token(generate_token())
                session.add(
                    SessionRecoveryToken(
                        user_id=user_id,
                        token_hash=token_hash,
                        created_at=expires_at - timedelta(minutes=5),
                        expires_at=expires_at,
                        consumed_at=consumed_at,
                        revoked_at=revoked_at,
                    )
                )
                if not should_delete:
                    retained_hashes.add(token_hash)

    settings = Settings.model_validate(
        {
            "postgres_user": "test_user",
            "postgres_password": "test_password",
            "postgres_db": "test_db",
            "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS": retention_days,
        }
    )
    monkeypatch.setattr(sys, "argv", ["restling-admin", "cleanup-auth"])
    monkeypatch.setattr(cli, "Settings", lambda: settings)

    def use_test_engine(_settings: object) -> Engine:
        return test_engine

    monkeypatch.setattr(cli, "create_database_engine", use_test_engine)

    cli.main()

    captured = capsys.readouterr()
    assert "Session-recovery tokens deleted: 3" in captured.out.splitlines()
    assert captured.err == ""

    with Session(test_engine) as session:
        remaining_hashes = set(
            session.scalars(select(SessionRecoveryToken.token_hash)).all()
        )
        assert remaining_hashes == retained_hashes
        assert session.get(User, user_id) is not None

    cli.main()

    captured = capsys.readouterr()
    assert "Session-recovery tokens deleted: 0" in captured.out.splitlines()
    assert captured.err == ""

    with Session(test_engine) as session:
        assert set(session.scalars(select(SessionRecoveryToken.token_hash))) == (
            retained_hashes
        )


def test_cleanup_auth_cli_drains_multiple_session_recovery_token_batches(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_engine: Engine,
) -> None:
    """Continue beyond the first 1,000 rows and report the aggregate count."""
    now = datetime.now(UTC)
    expires_at = now - timedelta(days=31)
    retained_hash = hash_token(generate_token())

    with Session(test_engine) as session:
        with session.begin():
            email = f"cli-recovery-batches-{uuid7().hex}@example.com"
            user = User(
                email=email,
                normalized_email=email,
                display_name="CLI Recovery Batch User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )
            session.add(user)
            session.flush()

            session.add_all(
                [
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=hash_token(generate_token()),
                        created_at=expires_at - timedelta(minutes=5),
                        expires_at=expires_at,
                    )
                    for _ in range(1001)
                ]
            )
            session.add(
                SessionRecoveryToken(
                    user_id=user.id,
                    token_hash=retained_hash,
                    created_at=now,
                    expires_at=now + timedelta(minutes=5),
                )
            )

    settings = Settings.model_validate(
        {
            "postgres_user": "test_user",
            "postgres_password": "test_password",
            "postgres_db": "test_db",
            "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS": 30,
        }
    )
    monkeypatch.setattr(sys, "argv", ["restling-admin", "cleanup-auth"])
    monkeypatch.setattr(cli, "Settings", lambda: settings)

    def use_test_engine(_settings: object) -> Engine:
        return test_engine

    monkeypatch.setattr(cli, "create_database_engine", use_test_engine)

    cli.main()

    captured = capsys.readouterr()
    assert "Session-recovery tokens deleted: 1001" in captured.out.splitlines()
    assert captured.err == ""

    with Session(test_engine) as session:
        remaining_hashes = set(
            session.scalars(select(SessionRecoveryToken.token_hash)).all()
        )
        assert remaining_hashes == {retained_hash}
