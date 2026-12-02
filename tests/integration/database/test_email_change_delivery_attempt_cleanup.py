"""PostgreSQL integration tests for email-change delivery-attempt cleanup."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID

import pytest
from sqlalchemy import Engine, event, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import EmailChangeDeliveryAttempt, User
from restling_server.users.service import cleanup_email_change_delivery_attempts

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def create_attempts(
    session: Session,
    *,
    timestamps: list[datetime],
) -> tuple[UUID, list[UUID]]:
    """Persist an account and delivery attempts with known timestamps."""
    with session.begin():
        email = f"delivery-cleanup-{uuid7().hex}@example.com"
        user = User(
            email=email,
            normalized_email=email,
            display_name="Delivery Cleanup Test User",
            status="active",
            system_role="user",
            password_hash="test-password-hash",
        )
        session.add(user)
        session.flush()
        user_id = user.id

        attempts = [
            EmailChangeDeliveryAttempt(user_id=user_id, created_at=timestamp)
            for timestamp in timestamps
        ]
        session.add_all(attempts)
        session.flush()
        attempt_ids = [attempt.id for attempt in attempts]

    return user_id, attempt_ids


def test_cleanup_respects_retention_boundary(db_session: Session) -> None:
    """Remove only attempts outside the rolling one-hour window."""
    cutoff = NOW - timedelta(hours=1)
    user_id, attempt_ids = create_attempts(
        db_session,
        timestamps=[
            cutoff - timedelta(microseconds=1),
            cutoff,
            cutoff + timedelta(microseconds=1),
            NOW,
        ],
    )

    assert (
        cleanup_email_change_delivery_attempts(db_session, now=NOW, batch_size=100) == 2
    )

    with db_session.begin():
        remaining_ids = set(
            db_session.scalars(select(EmailChangeDeliveryAttempt.id)).all()
        )
        assert remaining_ids == set(attempt_ids[2:])
        assert db_session.get(User, user_id) is not None


def test_cleanup_respects_batch_size_and_is_repeatable(db_session: Session) -> None:
    """Delete at most one bounded batch per invocation."""
    _, attempt_ids = create_attempts(
        db_session,
        timestamps=[NOW - timedelta(hours=2)] * 5 + [NOW],
    )

    for expected_count in (2, 2, 1, 0):
        assert (
            cleanup_email_change_delivery_attempts(db_session, now=NOW, batch_size=2)
            == expected_count
        )

    with db_session.begin():
        remaining_ids = set(
            db_session.scalars(select(EmailChangeDeliveryAttempt.id)).all()
        )
        assert remaining_ids == {attempt_ids[-1]}


def test_cleanup_returns_zero_for_empty_table(db_session: Session) -> None:
    """An empty table requires no cleanup."""
    assert (
        cleanup_email_change_delivery_attempts(db_session, now=NOW, batch_size=100) == 0
    )


@pytest.mark.parametrize("batch_size", [0, -1])
def test_cleanup_rejects_invalid_batch_size(
    db_session: Session,
    batch_size: int,
) -> None:
    """Invalid limits must not initiate a transaction."""
    with pytest.raises(ValueError, match="Cleanup batch size must be positive."):
        cleanup_email_change_delivery_attempts(
            db_session,
            now=NOW,
            batch_size=batch_size,
        )

    assert not db_session.in_transaction()


def test_cleanup_rejects_timezone_naive_timestamp(db_session: Session) -> None:
    """Cleanup requires an unambiguous timestamp."""
    with pytest.raises(ValueError, match="Cleanup time must be timezone-aware."):
        cleanup_email_change_delivery_attempts(
            db_session,
            now=NOW.replace(tzinfo=None),
            batch_size=100,
        )

    assert not db_session.in_transaction()


def test_cleanup_skips_locked_attempts(test_engine: Engine) -> None:
    """A locked obsolete record remains eligible for a later batch."""
    with Session(test_engine) as session:
        _, attempt_ids = create_attempts(
            session,
            timestamps=[NOW - timedelta(hours=3), NOW - timedelta(hours=2)],
        )
    locked_id, unlocked_id = attempt_ids

    with Session(test_engine) as locking_session:
        with locking_session.begin():
            locked_attempt = locking_session.scalar(
                select(EmailChangeDeliveryAttempt)
                .where(EmailChangeDeliveryAttempt.id == locked_id)
                .with_for_update()
            )
            assert locked_attempt is not None

            with Session(test_engine) as cleanup_session:
                assert (
                    cleanup_email_change_delivery_attempts(
                        cleanup_session,
                        now=NOW,
                        batch_size=100,
                    )
                    == 1
                )

            with Session(test_engine) as verification_session:
                assert verification_session.get(EmailChangeDeliveryAttempt, locked_id)
                assert (
                    verification_session.get(EmailChangeDeliveryAttempt, unlocked_id)
                    is None
                )

    with Session(test_engine) as session:
        assert (
            cleanup_email_change_delivery_attempts(session, now=NOW, batch_size=100)
            == 1
        )

    with Session(test_engine) as session:
        assert session.scalars(select(EmailChangeDeliveryAttempt.id)).all() == []


def test_concurrent_cleanup_does_not_delete_attempts_twice(
    test_engine: Engine,
) -> None:
    """Independent PostgreSQL sessions cannot claim the same attempt twice."""
    with Session(test_engine) as session:
        _, attempt_ids = create_attempts(
            session,
            timestamps=[NOW - timedelta(hours=2)] * 20 + [NOW],
        )

    barrier = Barrier(2, timeout=10)

    def run_cleanup() -> int:
        with Session(test_engine) as session:
            barrier.wait()
            return cleanup_email_change_delivery_attempts(
                session,
                now=NOW,
                batch_size=20,
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(run_cleanup)
        second = executor.submit(run_cleanup)
        assert first.result(timeout=15) + second.result(timeout=15) == 20

    with Session(test_engine) as session:
        remaining_ids = set(
            session.scalars(select(EmailChangeDeliveryAttempt.id)).all()
        )
        assert remaining_ids == {attempt_ids[-1]}


def test_cleanup_rolls_back_on_transaction_failure(test_engine: Engine) -> None:
    """A failed commit must preserve the original delivery-attempt record."""
    timestamp = NOW - timedelta(hours=2)
    with Session(test_engine) as session:
        user_id, attempt_ids = create_attempts(session, timestamps=[timestamp])
    attempt_id = attempt_ids[0]

    def fail_before_commit(_session: Session) -> None:
        raise RuntimeError("Simulated cleanup transaction failure")

    with Session(test_engine) as session:
        event.listen(session, "before_commit", fail_before_commit)
        try:
            with pytest.raises(
                RuntimeError, match="Simulated cleanup transaction failure"
            ):
                cleanup_email_change_delivery_attempts(session, now=NOW, batch_size=100)
            assert not session.in_transaction()
        finally:
            event.remove(session, "before_commit", fail_before_commit)

    with Session(test_engine) as session:
        attempt = session.get(EmailChangeDeliveryAttempt, attempt_id)
        assert attempt is not None
        assert attempt.user_id == user_id
        assert attempt.created_at == timestamp
