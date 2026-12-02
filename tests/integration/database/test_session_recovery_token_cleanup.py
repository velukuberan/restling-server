"""PostgreSQL integration tests for session-recovery token retention."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import SessionRecoveryToken, User
from restling_server.users.service import (
    InvalidSessionRecoveryTokenError,
    cleanup_session_recovery_tokens,
    list_session_recovery_sessions,
)
from restling_server.users.tokens import generate_token, hash_token


def test_cleanup_deletes_only_recovery_tokens_past_retention(
    test_engine: Engine,
) -> None:
    """Retain usable credentials and recent terminal history."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

    old = now - timedelta(days=31)
    recent = now - timedelta(days=29)
    expired_earlier = now - timedelta(days=60)

    cases = [
        # name, expires_at, consumed_at, revoked_at, delete
        ("consumed_old", old, old, None, True),
        ("revoked_old", old, None, old, True),
        ("expired_old", old, None, None, True),
        ("consumed_recent", recent, recent, None, False),
        ("revoked_recent", recent, None, recent, False),
        ("expired_recent", recent, None, None, False),
        (
            "consumed_recent_expired_earlier",
            expired_earlier,
            recent,
            None,
            False,
        ),
        (
            "revoked_recent_expired_earlier",
            expired_earlier,
            None,
            recent,
            False,
        ),
        (
            "still_valid",
            now + timedelta(minutes=5),
            None,
            None,
            False,
        ),
    ]

    token_hashes: dict[str, str] = {}

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-cleanup-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Cleanup Test User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            for name, expires_at, consumed_at, revoked_at, _ in cases:
                token_digest = hash_token(generate_token())
                token_hashes[name] = token_digest

                session.add(
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=token_digest,
                        created_at=expires_at - timedelta(minutes=5),
                        expires_at=expires_at,
                        consumed_at=consumed_at,
                        revoked_at=revoked_at,
                    )
                )

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=30,
            batch_size=100,
        )

    assert deleted_count == 3

    with Session(test_engine) as session:
        remaining_hashes = set(
            session.scalars(
                select(SessionRecoveryToken.token_hash).where(
                    SessionRecoveryToken.token_hash.in_(
                        token_hashes.values(),
                    ),
                )
            ).all()
        )

    for name, _, _, _, should_delete in cases:
        if should_delete:
            assert token_hashes[name] not in remaining_hashes
        else:
            assert token_hashes[name] in remaining_hashes


def test_cleanup_respects_recovery_token_retention_boundary(
    test_engine: Engine,
) -> None:
    """Delete credentials at the cutoff but retain newer history."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

    cutoff = now - timedelta(days=30)
    before_cutoff = cutoff - timedelta(microseconds=1)
    after_cutoff = cutoff + timedelta(microseconds=1)

    cases = [
        # name, expires_at, consumed_at, revoked_at, delete
        (
            "consumed_before_cutoff",
            cutoff,
            before_cutoff,
            None,
            True,
        ),
        ("consumed_at_cutoff", cutoff, cutoff, None, True),
        (
            "consumed_after_cutoff",
            after_cutoff,
            after_cutoff,
            None,
            False,
        ),
        (
            "revoked_before_cutoff",
            cutoff,
            None,
            before_cutoff,
            True,
        ),
        ("revoked_at_cutoff", cutoff, None, cutoff, True),
        (
            "revoked_after_cutoff",
            after_cutoff,
            None,
            after_cutoff,
            False,
        ),
        ("expired_before_cutoff", before_cutoff, None, None, True),
        ("expired_at_cutoff", cutoff, None, None, True),
        ("expired_after_cutoff", after_cutoff, None, None, False),
    ]

    token_hashes: dict[str, str] = {}

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-boundary-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Retention Boundary User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            for name, expires_at, consumed_at, revoked_at, _ in cases:
                token_digest = hash_token(generate_token())
                token_hashes[name] = token_digest

                session.add(
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=token_digest,
                        created_at=expires_at - timedelta(minutes=5),
                        expires_at=expires_at,
                        consumed_at=consumed_at,
                        revoked_at=revoked_at,
                    )
                )

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=30,
            batch_size=100,
        )

    assert deleted_count == 6

    with Session(test_engine) as session:
        remaining_hashes = set(
            session.scalars(
                select(SessionRecoveryToken.token_hash).where(
                    SessionRecoveryToken.token_hash.in_(
                        token_hashes.values(),
                    ),
                )
            ).all()
        )

    for name, _, _, _, should_delete in cases:
        if should_delete:
            assert token_hashes[name] not in remaining_hashes
        else:
            assert token_hashes[name] in remaining_hashes


def test_cleanup_respects_batch_size(
    test_engine: Engine,
) -> None:
    """Delete recovery credentials in bounded, repeatable batches."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    expired_at = now - timedelta(days=45)

    token_hashes: list[str] = []

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-batch-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Cleanup Batch User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            for _ in range(5):
                token_digest = hash_token(generate_token())
                token_hashes.append(token_digest)

                session.add(
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=token_digest,
                        created_at=expired_at - timedelta(minutes=5),
                        expires_at=expired_at,
                    )
                )

    expected_deletions = [2, 2, 1, 0]

    for expected_count in expected_deletions:
        with Session(test_engine) as session:
            deleted_count = cleanup_session_recovery_tokens(
                session,
                now=now,
                retention_days=30,
                batch_size=2,
            )

        assert deleted_count == expected_count

    with Session(test_engine) as session:
        remaining_tokens = session.scalars(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash.in_(token_hashes),
            )
        ).all()

        assert remaining_tokens == []


def test_cleanup_honors_configured_retention(
    test_engine: Engine,
) -> None:
    """Use the supplied retention period instead of a fixed default."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    expired_at = now - timedelta(days=10)

    token_digest = hash_token(generate_token())

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-retention-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Retention Test User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            session.add(
                SessionRecoveryToken(
                    user_id=user.id,
                    token_hash=token_digest,
                    created_at=expired_at - timedelta(minutes=5),
                    expires_at=expired_at,
                )
            )

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=30,
            batch_size=100,
        )

    assert deleted_count == 0

    with Session(test_engine) as session:
        retained_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == token_digest,
            )
        )

        assert retained_token is not None

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=7,
            batch_size=100,
        )

    assert deleted_count == 1

    with Session(test_engine) as session:
        deleted_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == token_digest,
            )
        )

        assert deleted_token is None


@pytest.mark.parametrize(
    ("retention_days", "batch_size"),
    [
        (0, 100),
        (-1, 100),
        (30, 0),
        (30, -1),
    ],
)
def test_cleanup_rejects_invalid_limits(
    test_engine: Engine,
    retention_days: int,
    batch_size: int,
) -> None:
    """Reject nonpositive retention periods and batch sizes."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

    with Session(test_engine) as session:
        with pytest.raises(ValueError):
            cleanup_session_recovery_tokens(
                session,
                now=now,
                retention_days=retention_days,
                batch_size=batch_size,
            )


def test_cleanup_rejects_timezone_naive_timestamp(
    test_engine: Engine,
) -> None:
    """Reject cleanup timestamps without timezone information."""
    now = datetime(2026, 12, 2, 12, 0)

    with Session(test_engine) as session:
        with pytest.raises(ValueError):
            cleanup_session_recovery_tokens(
                session,
                now=now,
                retention_days=30,
                batch_size=100,
            )


def test_concurrent_cleanup_does_not_delete_recovery_tokens_twice(
    test_engine: Engine,
) -> None:
    """Concurrent workers must not claim the same recovery credentials."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    expired_at = now - timedelta(days=45)

    token_hashes: list[str] = []

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-concurrent-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Concurrent Recovery Cleanup User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            for _ in range(5):
                token_digest = hash_token(generate_token())
                token_hashes.append(token_digest)

                session.add(
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=token_digest,
                        created_at=expired_at - timedelta(minutes=5),
                        expires_at=expired_at,
                    )
                )

    barrier = Barrier(2, timeout=10)

    def run_cleanup() -> int:
        """Run cleanup through an independent database session."""
        with Session(test_engine) as session:
            barrier.wait()

            return cleanup_session_recovery_tokens(
                session,
                now=now,
                retention_days=30,
                batch_size=3,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(run_cleanup)
        second = executor.submit(run_cleanup)

        results = [
            first.result(timeout=20),
            second.result(timeout=20),
        ]

    assert sum(results) == 5
    assert all(0 <= count <= 3 for count in results)

    with Session(test_engine) as session:
        remaining_tokens = session.scalars(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash.in_(token_hashes),
            )
        ).all()

        assert remaining_tokens == []


def test_cleanup_skips_locked_recovery_tokens(
    test_engine: Engine,
) -> None:
    """Skip locked credentials and delete other eligible records."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    expired_at = now - timedelta(days=45)

    locked_hash = hash_token(generate_token())
    unlocked_hash = hash_token(generate_token())

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-locked-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Locked Recovery Cleanup User",
                status="active",
                system_role="user",
                password_hash="test-password-hash",
            )

            session.add(user)
            session.flush()

            for token_digest in (locked_hash, unlocked_hash):
                session.add(
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=token_digest,
                        created_at=expired_at - timedelta(minutes=5),
                        expires_at=expired_at,
                    )
                )

    with Session(test_engine) as locking_session:
        with locking_session.begin():
            locked_token = locking_session.scalar(
                select(SessionRecoveryToken)
                .where(
                    SessionRecoveryToken.token_hash == locked_hash,
                )
                .with_for_update()
            )

            assert locked_token is not None

            with test_engine.connect() as connection:
                connection.execute(text("SET lock_timeout = '2s'"))
                connection.commit()

                with Session(bind=connection) as cleanup_session:
                    deleted_count = cleanup_session_recovery_tokens(
                        cleanup_session,
                        now=now,
                        retention_days=30,
                        batch_size=100,
                    )

            assert deleted_count == 1

            with Session(test_engine) as verification_session:
                remaining_hashes = set(
                    verification_session.scalars(
                        select(SessionRecoveryToken.token_hash).where(
                            SessionRecoveryToken.token_hash.in_(
                                (locked_hash, unlocked_hash),
                            )
                        )
                    ).all()
                )

                assert remaining_hashes == {locked_hash}

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=30,
            batch_size=100,
        )

    assert deleted_count == 1

    with Session(test_engine) as session:
        remaining_tokens = session.scalars(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash.in_(
                    (locked_hash, unlocked_hash),
                )
            )
        ).all()

        assert remaining_tokens == []


def test_cleanup_preserves_recovery_credential_validity(
    test_engine: Engine,
) -> None:
    """Cleanup must not change which recovery credentials are usable."""
    now = datetime.now(UTC)

    expired_at = now - timedelta(days=45)
    valid_expires_at = now + timedelta(minutes=5)

    expired_token = generate_token()
    valid_token = generate_token()

    expired_hash = hash_token(expired_token)
    valid_hash = hash_token(valid_token)

    with Session(test_engine) as session:
        with session.begin():
            email = f"recovery-validity-{uuid7().hex}@example.com"

            user = User(
                email=email,
                normalized_email=email,
                display_name="Recovery Cleanup Validity User",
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
                        token_hash=expired_hash,
                        created_at=expired_at - timedelta(minutes=5),
                        expires_at=expired_at,
                    ),
                    SessionRecoveryToken(
                        user_id=user.id,
                        token_hash=valid_hash,
                        created_at=now,
                        expires_at=valid_expires_at,
                    ),
                ]
            )

    # Before cleanup: the expired credential is already unusable.
    with Session(test_engine) as session:
        with pytest.raises(
            InvalidSessionRecoveryTokenError,
            match=r"Invalid session recovery credential\.",
        ):
            list_session_recovery_sessions(
                session,
                recovery_token=expired_token,
            )

    # The usable credential can retrieve an empty session list.
    with Session(test_engine) as session:
        results = list_session_recovery_sessions(
            session,
            recovery_token=valid_token,
        )

        assert results == []

    with Session(test_engine) as session:
        deleted_count = cleanup_session_recovery_tokens(
            session,
            now=now,
            retention_days=30,
            batch_size=100,
        )

    assert deleted_count == 1

    # After cleanup: the expired credential remains unusable.
    with Session(test_engine) as session:
        with pytest.raises(
            InvalidSessionRecoveryTokenError,
            match=r"Invalid session recovery credential\.",
        ):
            list_session_recovery_sessions(
                session,
                recovery_token=expired_token,
            )

    # The valid credential remains usable.
    with Session(test_engine) as session:
        results = list_session_recovery_sessions(
            session,
            recovery_token=valid_token,
        )

        assert results == []

    with Session(test_engine) as session:
        stored_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == valid_hash,
            )
        )

        assert stored_token is not None
        assert stored_token.created_at == now
        assert stored_token.expires_at == valid_expires_at
        assert stored_token.consumed_at is None
        assert stored_token.revoked_at is None

        deleted_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == expired_hash,
            )
        )

        assert deleted_token is None
