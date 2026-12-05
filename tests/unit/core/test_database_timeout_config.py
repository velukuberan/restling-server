"""Validated database connection, pool and readiness timeout settings."""

from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import event
from sqlalchemy.pool import QueuePool

from restling_server.core.config import Settings
from restling_server.core.database import create_database_engine

CONNECT = "RESTLING_DATABASE_CONNECT_TIMEOUT_SECONDS"
POOL = "RESTLING_DATABASE_POOL_TIMEOUT_SECONDS"
READINESS = "RESTLING_DATABASE_READINESS_TIMEOUT_SECONDS"


@pytest.fixture
def timeout_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    for name, field in Settings.model_fields.items():
        alias = field.validation_alias
        variable = alias if isinstance(alias, str) else name
        monkeypatch.delenv(variable.upper(), raising=False)
        monkeypatch.delenv(variable.lower(), raising=False)
    monkeypatch.setenv("POSTGRES_USER", "test_user")
    monkeypatch.setenv("POSTGRES_PASSWORD", "synthetic-test-password")
    monkeypatch.setenv("POSTGRES_DB", "test_db")


def test_database_timeout_defaults(timeout_environment: None) -> None:
    settings = Settings()  # pyright: ignore[reportCallIssue]
    assert settings.database_connect_timeout_seconds == 3
    assert settings.database_pool_timeout_seconds == 3
    assert settings.database_readiness_timeout_seconds == 2


def test_database_timeout_overrides_reach_engine(
    timeout_environment: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CONNECT, "7")
    monkeypatch.setenv(POOL, "4")
    monkeypatch.setenv(READINESS, "5")
    settings = Settings()  # pyright: ignore[reportCallIssue]
    assert settings.database_connect_timeout_seconds == 7
    assert settings.database_pool_timeout_seconds == 4
    assert settings.database_readiness_timeout_seconds == 5

    class ConnectionIntercepted(Exception):
        """Stop before contacting a real database."""

    def intercept_connect(
        dialect: object,
        connection_record: object,
        args: list[object],
        kwargs: dict[str, object],
    ) -> None:
        assert kwargs["connect_timeout"] == 7
        raise ConnectionIntercepted

    engine = create_database_engine(settings)
    try:
        pool = engine.pool
        assert isinstance(pool, QueuePool)
        assert pool.timeout() == 4
        event.listen(engine, "do_connect", intercept_connect)
        with pytest.raises(ConnectionIntercepted):
            with engine.connect():
                pytest.fail("Connection should have been intercepted.")
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        (CONNECT, "0"),
        (CONNECT, "1"),
        (CONNECT, "-1"),
        (POOL, "0"),
        (POOL, "-1"),
        (READINESS, "0"),
        (READINESS, "-1"),
        (READINESS, "2147484"),
    ],
)
def test_database_timeout_rejects_invalid_values(
    timeout_environment: None,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
) -> None:
    monkeypatch.setenv(variable, value)
    with pytest.raises(ValidationError):
        Settings()  # pyright: ignore[reportCallIssue]
