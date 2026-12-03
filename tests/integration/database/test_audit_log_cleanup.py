"""PostgreSQL integration tests for audit-log retention cleanup."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID

import pytest
from sqlalchemy import Engine, event, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import AuditLog, User
from restling_server.users.service import cleanup_audit_logs

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def create_audit_logs(
    session: Session,
    *,
    timestamps: list[datetime],
) -> list[UUID]:
    """Persist audit records with known timestamps and independent identifiers."""
    with session.begin():
        logs = [
            AuditLog(
                actor_user_id=uuid7(),
                target_user_id=uuid7(),
                action="test_event",
                created_at=timestamp,
                event_metadata={"source": "cleanup-test"},
            )
            for timestamp in timestamps
        ]
        session.add_all(logs)
        session.flush()
        log_ids = [log.id for log in logs]

    return log_ids


@pytest.mark.parametrize("retention_days", [1, 90, 365, 730])
def test_cleanup_respects_retention_boundary(
    db_session: Session,
    retention_days: int,
) -> None:
    """Delete records at or before the configured cutoff."""
    cutoff = NOW - timedelta(days=retention_days)
    log_ids = create_audit_logs(
        db_session,
        timestamps=[
            cutoff - timedelta(microseconds=1),
            cutoff,
            cutoff + timedelta(microseconds=1),
            NOW,
        ],
    )

    assert (
        cleanup_audit_logs(
            db_session, now=NOW, retention_days=retention_days, batch_size=100
        )
        == 2
    )

    with db_session.begin():
        assert set(db_session.scalars(select(AuditLog.id)).all()) == set(log_ids[2:])


def test_cleanup_orders_oldest_first_and_breaks_ties_by_id(
    db_session: Session,
) -> None:
    """Creation time takes priority over insertion order and UUID."""
    log_ids = create_audit_logs(
        db_session,
        timestamps=[
            NOW - timedelta(days=400),
            NOW - timedelta(days=500),
            NOW - timedelta(days=500),
            NOW,
        ],
    )
    first, second = sorted(log_ids[1:3])
    remaining_ids = set(log_ids)

    for deleted_id in (first, second, log_ids[0]):
        assert (
            cleanup_audit_logs(db_session, now=NOW, retention_days=365, batch_size=1)
            == 1
        )
        remaining_ids.remove(deleted_id)

        with db_session.begin():
            assert set(db_session.scalars(select(AuditLog.id)).all()) == remaining_ids

    assert remaining_ids == {log_ids[3]}
    assert (
        cleanup_audit_logs(db_session, now=NOW, retention_days=365, batch_size=1) == 0
    )


def test_cleanup_respects_batch_size_and_is_repeatable(db_session: Session) -> None:
    """Each invocation deletes at most one bounded batch."""
    log_ids = create_audit_logs(
        db_session,
        timestamps=[NOW - timedelta(days=400)] * 5 + [NOW],
    )

    for expected_count in (2, 2, 1, 0):
        assert (
            cleanup_audit_logs(db_session, now=NOW, retention_days=365, batch_size=2)
            == expected_count
        )

    with db_session.begin():
        assert set(db_session.scalars(select(AuditLog.id)).all()) == {log_ids[-1]}


def test_cleanup_returns_zero_for_empty_table(db_session: Session) -> None:
    """An empty audit table requires no cleanup."""
    assert (
        cleanup_audit_logs(db_session, now=NOW, retention_days=365, batch_size=100) == 0
    )


@pytest.mark.parametrize(
    ("retention_days", "batch_size", "message"),
    [
        (0, 100, "Audit-log retention must be positive."),
        (-1, 100, "Audit-log retention must be positive."),
        (365, 0, "Cleanup batch size must be positive."),
        (365, -1, "Cleanup batch size must be positive."),
    ],
)
def test_cleanup_rejects_invalid_arguments(
    db_session: Session,
    retention_days: int,
    batch_size: int,
    message: str,
) -> None:
    """Invalid arguments cannot initiate a transaction."""
    with pytest.raises(ValueError, match=message):
        cleanup_audit_logs(
            db_session, now=NOW, retention_days=retention_days, batch_size=batch_size
        )

    assert not db_session.in_transaction()


def test_cleanup_rejects_timezone_naive_timestamp(db_session: Session) -> None:
    """Retention requires an unambiguous timestamp."""
    with pytest.raises(ValueError, match="Cleanup time must be timezone-aware."):
        cleanup_audit_logs(
            db_session,
            now=NOW.replace(tzinfo=None),
            retention_days=365,
            batch_size=100,
        )

    assert not db_session.in_transaction()


def test_cleanup_preserves_recent_history_after_account_deletion(
    db_session: Session,
) -> None:
    """Audit retention is independent of account existence."""
    with db_session.begin():
        user = User(
            email="audit-cleanup@example.com",
            normalized_email="audit-cleanup@example.com",
            display_name="Audit Cleanup User",
            status="active",
            system_role="user",
            password_hash="test-password-hash",
        )
        db_session.add(user)
        db_session.flush()
        user_id = user.id
        old_log = AuditLog(
            actor_user_id=user_id,
            target_user_id=user_id,
            action="test_event",
            created_at=NOW - timedelta(days=400),
        )
        recent_log = AuditLog(
            actor_user_id=user_id,
            target_user_id=user_id,
            action="test_event",
            created_at=NOW - timedelta(days=1),
            event_metadata={"source": "cleanup-test"},
        )
        db_session.add_all([old_log, recent_log])
        db_session.flush()
        old_id, recent_id = old_log.id, recent_log.id
        db_session.delete(user)

    assert (
        cleanup_audit_logs(db_session, now=NOW, retention_days=365, batch_size=100) == 1
    )

    with db_session.begin():
        assert db_session.get(User, user_id) is None
        assert db_session.get(AuditLog, old_id) is None
        retained = db_session.get(AuditLog, recent_id)
        assert retained is not None
        assert retained.actor_user_id == user_id
        assert retained.target_user_id == user_id
        assert retained.action == "test_event"
        assert retained.created_at == NOW - timedelta(days=1)
        assert retained.event_metadata == {"source": "cleanup-test"}


def test_cleanup_skips_locked_records(test_engine: Engine) -> None:
    """A locked eligible record remains available for a subsequent batch."""
    with Session(test_engine) as session:
        locked_id, unlocked_id = create_audit_logs(
            session,
            timestamps=[NOW - timedelta(days=500), NOW - timedelta(days=400)],
        )

    with Session(test_engine) as locking_session, locking_session.begin():
        locked = locking_session.scalar(
            select(AuditLog).where(AuditLog.id == locked_id).with_for_update()
        )
        assert locked is not None

        with Session(test_engine) as session:
            assert (
                cleanup_audit_logs(session, now=NOW, retention_days=365, batch_size=100)
                == 1
            )

        with Session(test_engine) as session:
            assert session.get(AuditLog, locked_id) is not None
            assert session.get(AuditLog, unlocked_id) is None

    with Session(test_engine) as session:
        assert (
            cleanup_audit_logs(session, now=NOW, retention_days=365, batch_size=100)
            == 1
        )

    with Session(test_engine) as session:
        assert session.scalars(select(AuditLog.id)).all() == []


def test_concurrent_cleanup_does_not_delete_records_twice(test_engine: Engine) -> None:
    """Independent transactions cannot claim the same audit records twice."""
    with Session(test_engine) as session:
        log_ids = create_audit_logs(
            session,
            timestamps=[NOW - timedelta(days=400)] * 20 + [NOW],
        )

    barrier = Barrier(2, timeout=10)

    def run_cleanup() -> int:
        with Session(test_engine) as session:
            barrier.wait()
            return cleanup_audit_logs(
                session, now=NOW, retention_days=365, batch_size=20
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(run_cleanup)
        second = executor.submit(run_cleanup)
        assert first.result(timeout=15) + second.result(timeout=15) == 20

    with Session(test_engine) as session:
        assert set(session.scalars(select(AuditLog.id)).all()) == {log_ids[-1]}


def test_cleanup_rolls_back_on_transaction_failure(test_engine: Engine) -> None:
    """A failed commit preserves the audit record and its metadata."""
    timestamp = NOW - timedelta(days=400)
    with Session(test_engine) as session:
        (log_id,) = create_audit_logs(session, timestamps=[timestamp])

    def fail_before_commit(_session: Session) -> None:
        raise RuntimeError("Simulated cleanup transaction failure")

    with Session(test_engine) as session:
        event.listen(session, "before_commit", fail_before_commit)
        try:
            with pytest.raises(
                RuntimeError, match="Simulated cleanup transaction failure"
            ):
                cleanup_audit_logs(session, now=NOW, retention_days=365, batch_size=100)
            assert not session.in_transaction()
        finally:
            event.remove(session, "before_commit", fail_before_commit)

    with Session(test_engine) as session:
        retained = session.get(AuditLog, log_id)
        assert retained is not None
        assert retained.created_at == timestamp
        assert retained.action == "test_event"
        assert retained.event_metadata == {"source": "cleanup-test"}
