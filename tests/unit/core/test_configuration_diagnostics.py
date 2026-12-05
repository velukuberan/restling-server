"""Configuration failures must not disclose sensitive operational inputs."""

import asyncio
import subprocess
import sys
import traceback
from pathlib import Path

import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from pydantic_settings import EnvSettingsSource, SettingsError

from restling_server.core.config import Settings, load_settings
from restling_server.main import lifespan
from restling_server.users import cli

DATABASE_SECRET = "synthetic-db-secret-8472"
SMTP_SECRET = "synthetic-smtp-secret-8472"
URL_SECRET = "synthetic-url-secret-8472"
SAFE_MESSAGE = "Invalid or incomplete server configuration."


@pytest.fixture
def configuration(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Use explicit synthetic settings rather than deployment configuration."""
    monkeypatch.chdir(tmp_path)
    for name, field in Settings.model_fields.items():
        alias = field.validation_alias
        variable = alias if isinstance(alias, str) else name
        monkeypatch.delenv(variable.upper(), raising=False)
        monkeypatch.delenv(variable.lower(), raising=False)

    monkeypatch.setenv("POSTGRES_USER", "test_user")
    monkeypatch.setenv("POSTGRES_PASSWORD", DATABASE_SECRET)
    monkeypatch.setenv("POSTGRES_DB", "test_db")


def assert_no_secrets(diagnostic: str) -> None:
    assert DATABASE_SECRET not in diagnostic
    assert SMTP_SECRET not in diagnostic
    assert URL_SECRET not in diagnostic
    assert "input_value=" not in diagnostic


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("POSTGRES_PORT", DATABASE_SECRET),
        ("RESTLING_SMTP_PASSWORD", SMTP_SECRET),
        ("RESTLING_PUBLIC_URL", f"https://user:{URL_SECRET}@example.com"),
    ],
)
def test_rendered_validation_errors_hide_inputs(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
) -> None:
    monkeypatch.setenv(variable, value)

    with pytest.raises(ValidationError) as exc_info:
        Settings()  # pyright: ignore[reportCallIssue]

    assert_no_secrets(str(exc_info.value))
    assert_no_secrets(repr(exc_info.value))


def test_operational_loader_preserves_valid_settings(configuration: None) -> None:
    settings = load_settings()

    assert settings.postgres_password.get_secret_value() == DATABASE_SECRET
    assert settings.postgres_db == "test_db"


def test_operational_loader_discards_validation_exception(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RESTLING_SMTP_PASSWORD", SMTP_SECRET)

    with pytest.raises(RuntimeError, match=SAFE_MESSAGE) as exc_info:
        load_settings()

    error = exc_info.value
    assert error.__cause__ is None
    assert error.__context__ is None
    assert_no_secrets("".join(traceback.format_exception(error)))


def test_operational_loader_discards_settings_source_exception(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_source(source: EnvSettingsSource) -> dict[str, object]:
        raise SettingsError(SMTP_SECRET)

    monkeypatch.setattr(EnvSettingsSource, "__call__", fail_source)

    with pytest.raises(RuntimeError, match=SAFE_MESSAGE) as exc_info:
        load_settings()

    assert exc_info.value.__context__ is None
    assert_no_secrets("".join(traceback.format_exception(exc_info.value)))


def test_startup_rejects_invalid_configuration_safely(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RESTLING_SMTP_PASSWORD", SMTP_SECRET)

    async def start_application() -> None:
        async with lifespan(FastAPI()):
            pytest.fail("Invalid configuration must prevent startup.")

    with pytest.raises(RuntimeError, match=SAFE_MESSAGE) as exc_info:
        asyncio.run(start_application())

    assert_no_secrets("".join(traceback.format_exception(exc_info.value)))


def test_migration_rejects_invalid_configuration_safely(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RESTLING_SMTP_PASSWORD", SMTP_SECRET)
    project_root = Path(__file__).resolve().parents[3]

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(project_root / "alembic.ini"),
            "upgrade",
            "head",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )

    assert result.returncode != 0
    assert SAFE_MESSAGE in result.stderr
    assert_no_secrets(result.stdout + result.stderr)


@pytest.mark.parametrize("command", ["bootstrap", "invite", "cleanup-auth"])
@pytest.mark.parametrize("source_failure", [False, True])
def test_cli_rejects_invalid_configuration_safely(
    configuration: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    source_failure: bool,
) -> None:
    args = ["restling-admin", command]
    if command == "invite":
        args.extend(["--user", "pending@example.com"])
    monkeypatch.setattr(sys, "argv", args)
    answers = iter(["admin@example.com", "Administrator"])

    def fake_input(prompt: str) -> str:
        return next(answers)

    def fake_getpass(prompt: str) -> str:
        return "synthetic-password"

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(cli, "getpass", fake_getpass)
    monkeypatch.setenv("RESTLING_SMTP_PASSWORD", SMTP_SECRET)

    if source_failure:

        def fail_source(source: EnvSettingsSource) -> dict[str, object]:
            raise SettingsError(SMTP_SECRET)

        monkeypatch.setattr(EnvSettingsSource, "__call__", fail_source)

    with pytest.raises(SystemExit) as exc_info:
        cli.main()

    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    expected = (
        "Invalid or incomplete database configuration."
        if command == "bootstrap"
        else SAFE_MESSAGE
    )
    assert expected in captured.err
    assert "Traceback" not in captured.err
    assert_no_secrets(captured.out + captured.err)
