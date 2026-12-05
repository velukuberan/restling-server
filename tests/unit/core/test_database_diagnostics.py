"""Security invariants for the shared database engine configuration."""

from pathlib import Path

import pytest

from restling_server.core.config import Settings
from restling_server.core.database import create_database_engine


def test_database_engine_hides_statement_parameters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    for name, field in Settings.model_fields.items():
        alias = field.validation_alias
        variable = alias if isinstance(alias, str) else name
        monkeypatch.delenv(variable.upper(), raising=False)
        monkeypatch.delenv(variable.lower(), raising=False)
    monkeypatch.setenv("POSTGRES_USER", "test_user")
    monkeypatch.setenv("POSTGRES_PASSWORD", "synthetic-test-password")
    monkeypatch.setenv("POSTGRES_DB", "test_db")

    settings = Settings()  # pyright: ignore[reportCallIssue]
    engine = create_database_engine(settings)
    try:
        assert engine.hide_parameters is True
    finally:
        engine.dispose()
