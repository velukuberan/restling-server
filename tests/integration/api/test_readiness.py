"""Database readiness HTTP contracts and PostgreSQL failure recovery."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from psycopg import OperationalError
from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.pool import QueuePool

import restling_server.main as main
from restling_server.core.config import Settings

READY = {"status": "ready", "service": "restling-server"}
UNAVAILABLE = {
    "error": {
        "code": "DATABASE_UNAVAILABLE",
        "message": "Database is unavailable.",
    }
}


@pytest.fixture
def readiness_database(test_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the real application lifespan at an isolated PostgreSQL database."""
    database = test_engine.url.database
    assert database is not None
    monkeypatch.setenv("POSTGRES_DB", database)
    monkeypatch.setenv("RESTLING_DATABASE_POOL_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("RESTLING_DATABASE_READINESS_TIMEOUT_SECONDS", "1")


def assert_ready(client: TestClient) -> None:
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json() == READY
    assert response.headers["Cache-Control"] == "no-store"


def assert_unavailable(client: TestClient) -> None:
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == UNAVAILABLE
    assert response.headers["Cache-Control"] == "no-store"

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "restling-server"}


def test_readiness_uses_real_database_and_releases_connection(
    readiness_database: None,
) -> None:
    with TestClient(main.app) as client:
        engine: Engine = main.app.state.engine
        pool = engine.pool
        assert isinstance(pool, QueuePool)
        assert pool.checkedout() == 0
        assert_ready(client)
        assert pool.checkedout() == 0
        assert_ready(client)
        assert pool.checkedout() == 0


def test_readiness_reports_missing_database_without_affecting_liveness(
    readiness_database: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("POSTGRES_DB", f"restling_missing_{uuid4().hex}")

    with TestClient(main.app) as client:
        assert_unavailable(client)


def test_readiness_recovers_from_driver_connection_failure(
    readiness_database: None,
) -> None:
    def fail_connect(
        dialect: object,
        connection_record: object,
        args: list[object],
        kwargs: dict[str, object],
    ) -> None:
        raise OperationalError("synthetic-sensitive-database-diagnostic")

    with TestClient(main.app) as client:
        engine: Engine = main.app.state.engine
        assert_ready(client)
        # Force a new physical connection while retaining the application engine.
        engine.dispose()
        event.listen(engine, "do_connect", fail_connect)
        try:
            assert_unavailable(client)
        finally:
            event.remove(engine, "do_connect", fail_connect)

        assert_ready(client)


def test_readiness_reports_pool_exhaustion_and_recovers(
    readiness_database: None,
    test_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Use a real, deliberately small pool to exercise exhaustion without
    # opening the production pool's full allowance of database connections.
    engine = create_engine(
        test_engine.url,
        pool_pre_ping=True,
        pool_size=1,
        max_overflow=0,
        pool_timeout=1,
    )

    def use_engine(settings: Settings) -> Engine:
        return engine

    monkeypatch.setattr(main, "create_database_engine", use_engine)
    try:
        with TestClient(main.app) as client:
            assert_ready(client)
            with engine.connect():
                assert_unavailable(client)
            assert_ready(client)
    finally:
        engine.dispose()


def test_readiness_statement_timeout_is_local_and_recovers(
    readiness_database: None,
) -> None:
    def delay_probe(
        connection: Connection,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        if statement == "SELECT 1":
            assert connection.scalar(text("SHOW statement_timeout")) == "1s"
            # PostgreSQL, rather than a simulated exception, cancels this query.
            connection.execute(text("SELECT pg_sleep(5)"))
            pytest.fail("The readiness statement timeout did not cancel the query.")

    with TestClient(main.app) as client:
        engine: Engine = main.app.state.engine
        pool = engine.pool
        assert isinstance(pool, QueuePool)
        with engine.connect() as connection:
            original_timeout = connection.scalar(text("SHOW statement_timeout"))

        assert_ready(client)
        with engine.connect() as connection:
            assert connection.scalar(text("SHOW statement_timeout")) == original_timeout

        event.listen(engine, "before_cursor_execute", delay_probe)
        try:
            assert_unavailable(client)
        finally:
            event.remove(engine, "before_cursor_execute", delay_probe)

        assert pool.checkedout() == 0
        with engine.connect() as connection:
            assert connection.scalar(text("SHOW statement_timeout")) == original_timeout
        assert_ready(client)
