"""Unit tests for server configuration validation."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from restling_server.core.config import Settings


def make_settings(
    public_url: str,
    **overrides: object,
) -> Settings:
    """Build settings with explicit test defaults."""
    return Settings.model_validate(
        {
            "postgres_user": "test_user",
            "postgres_password": "test_password",
            "postgres_db": "test_db",
            "RESTLING_PUBLIC_URL": public_url,
            "RESTLING_SMTP_HOST": None,
            "RESTLING_SMTP_PORT": 587,
            "RESTLING_SMTP_SECURITY": "starttls",
            "RESTLING_SMTP_USERNAME": None,
            "RESTLING_SMTP_PASSWORD": None,
            "RESTLING_SMTP_FROM_EMAIL": None,
            **overrides,
        }
    )


@pytest.mark.parametrize(
    "public_url",
    [
        "https://restling.example.com",
        "https://restling.example.com:8443",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://[::1]:8000",
    ],
)
def test_trusted_public_urls_are_accepted(public_url: str) -> None:
    """Allow HTTPS and local development HTTP URLs."""
    settings = make_settings(public_url)

    assert settings.public_url is not None


@pytest.mark.parametrize(
    "public_url",
    [
        "http://restling.example.com",
        "http://192.168.1.100:8000",
        "https://user:password@restling.example.com",
        "https://restling.example.com?token=abc",
        "https://restling.example.com#activation",
        "not-a-url",
    ],
)
def test_untrusted_public_urls_are_rejected(public_url: str) -> None:
    """Reject insecure or malformed public URLs."""
    with pytest.raises(ValidationError):
        make_settings(public_url)


def test_smtp_is_disabled_by_default() -> None:
    """SMTP remains optional for self-hosted installations."""
    settings = make_settings("http://localhost:8000")

    assert settings.smtp_host is None
    assert settings.smtp_username is None
    assert settings.smtp_password is None
    assert settings.smtp_from_email is None


def test_authenticated_smtp_configuration_is_accepted() -> None:
    """Allow a complete authenticated SMTP configuration."""
    settings = make_settings(
        "https://restling.example.com",
        RESTLING_SMTP_HOST="smtp.example.com",
        RESTLING_SMTP_PORT=587,
        RESTLING_SMTP_SECURITY="starttls",
        RESTLING_SMTP_USERNAME="restling",
        RESTLING_SMTP_PASSWORD="example-test-password",
        RESTLING_SMTP_FROM_EMAIL="noreply@example.com",
    )

    assert settings.smtp_host == "smtp.example.com"
    assert settings.smtp_port == 587
    assert settings.smtp_security == "starttls"
    assert settings.smtp_username == "restling"
    assert settings.smtp_password is not None
    assert settings.smtp_password.get_secret_value() == "example-test-password"
    assert str(settings.smtp_from_email) == "noreply@example.com"


def test_smtp_without_authentication_is_accepted() -> None:
    """Support SMTP servers that don't require authentication."""
    settings = make_settings(
        "http://localhost:8000",
        RESTLING_SMTP_HOST="localhost",
        RESTLING_SMTP_SECURITY="none",
        RESTLING_SMTP_FROM_EMAIL="restling@example.com",
    )

    assert settings.smtp_host == "localhost"
    assert settings.smtp_username is None
    assert settings.smtp_password is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"RESTLING_SMTP_HOST": ""},
        {"RESTLING_SMTP_HOST": "smtp.example.com"},
        {"RESTLING_SMTP_USERNAME": "restling"},
        {"RESTLING_SMTP_PASSWORD": "secret"},
        {
            "RESTLING_SMTP_HOST": "smtp.example.com",
            "RESTLING_SMTP_FROM_EMAIL": "invalid-email",
        },
        {
            "RESTLING_SMTP_HOST": "smtp.example.com",
            "RESTLING_SMTP_FROM_EMAIL": "noreply@example.com",
            "RESTLING_SMTP_USERNAME": "restling",
        },
        {
            "RESTLING_SMTP_HOST": "smtp.example.com",
            "RESTLING_SMTP_FROM_EMAIL": "noreply@example.com",
            "RESTLING_SMTP_PASSWORD": "secret",
        },
        {
            "RESTLING_SMTP_HOST": "smtp.example.com",
            "RESTLING_SMTP_FROM_EMAIL": "noreply@example.com",
            "RESTLING_SMTP_PORT": 0,
        },
        {
            "RESTLING_SMTP_HOST": "smtp.example.com",
            "RESTLING_SMTP_FROM_EMAIL": "noreply@example.com",
            "RESTLING_SMTP_SECURITY": "invalid",
        },
    ],
)
def test_incomplete_smtp_configuration_is_rejected(
    overrides: dict[str, object],
) -> None:
    """Reject invalid or incomplete SMTP settings."""
    with pytest.raises(ValidationError):
        make_settings(
            "https://restling.example.com",
            **overrides,
        )


@pytest.mark.parametrize(
    "smtp_host",
    [
        "smtp.example.com",
        "192.168.1.100",
    ],
)
def test_unencrypted_remote_smtp_is_rejected(
    smtp_host: str,
) -> None:
    """Never permit unencrypted SMTP connections to remote hosts."""
    with pytest.raises(ValidationError):
        make_settings(
            "https://restling.example.com",
            RESTLING_SMTP_HOST=smtp_host,
            RESTLING_SMTP_SECURITY="none",
            RESTLING_SMTP_FROM_EMAIL="noreply@example.com",
        )


@pytest.mark.parametrize(
    "smtp_host",
    [
        "localhost",
        "127.0.0.1",
        "::1",
    ],
)
def test_unencrypted_local_smtp_is_accepted(
    smtp_host: str,
) -> None:
    """Permit local development mail servers without TLS."""
    settings = make_settings(
        "http://localhost:8000",
        RESTLING_SMTP_HOST=smtp_host,
        RESTLING_SMTP_SECURITY="none",
        RESTLING_SMTP_FROM_EMAIL="noreply@example.com",
    )

    assert settings.smtp_host == smtp_host
    assert settings.smtp_security == "none"


def test_unencrypted_smtp_with_credentials_is_rejected() -> None:
    """Never transmit SMTP authentication credentials without TLS."""
    with pytest.raises(ValidationError):
        make_settings(
            "http://localhost:8000",
            RESTLING_SMTP_HOST="localhost",
            RESTLING_SMTP_SECURITY="none",
            RESTLING_SMTP_FROM_EMAIL="noreply@example.com",
            RESTLING_SMTP_USERNAME="restling",
            RESTLING_SMTP_PASSWORD="test-password",
        )


def test_authentication_settings_have_secure_defaults() -> None:
    settings = make_settings("http://localhost:8000")

    assert settings.access_token_expiry_minutes == 15
    assert settings.refresh_session_expiry_days == 7
    assert settings.max_active_sessions == 2


def test_authentication_settings_are_configurable() -> None:
    settings = make_settings(
        "http://localhost:8000",
        RESTLING_ACCESS_TOKEN_EXPIRY_MINUTES=30,
        RESTLING_REFRESH_SESSION_EXPIRY_DAYS=14,
        RESTLING_MAX_ACTIVE_SESSIONS=5,
    )

    assert settings.access_token_expiry_minutes == 30
    assert settings.refresh_session_expiry_days == 14
    assert settings.max_active_sessions == 5


@pytest.mark.parametrize(
    "setting",
    [
        "RESTLING_ACCESS_TOKEN_EXPIRY_MINUTES",
        "RESTLING_REFRESH_SESSION_EXPIRY_DAYS",
        "RESTLING_MAX_ACTIVE_SESSIONS",
    ],
)
@pytest.mark.parametrize("invalid_value", [0, -1])
def test_authentication_settings_reject_nonpositive_values(
    setting: str,
    invalid_value: int,
) -> None:
    with pytest.raises(ValidationError):
        make_settings(
            "http://localhost:8000",
            **{setting: invalid_value},
        )


@pytest.mark.parametrize(
    ("configured_value", "expected_value"),
    [
        (None, 30),
        (7, 7),
        (90, 90),
    ],
)
def test_one_time_token_retention_configuration(
    configured_value: int | None,
    expected_value: int,
) -> None:
    """One-time-token retention defaults to 30 days and is configurable."""
    overrides: dict[str, object] = {}

    if configured_value is not None:
        overrides["RESTLING_ONE_TIME_TOKEN_RETENTION_DAYS"] = configured_value

    settings = make_settings(
        "http://localhost:8000",
        **overrides,
    )

    assert settings.one_time_token_retention_days == expected_value


@pytest.mark.parametrize("invalid_value", [0, -1])
def test_one_time_token_retention_rejects_nonpositive_values(
    invalid_value: int,
) -> None:
    """One-time-token retention must be at least one day."""
    with pytest.raises(ValidationError):
        make_settings(
            "http://localhost:8000",
            RESTLING_ONE_TIME_TOKEN_RETENTION_DAYS=invalid_value,
        )


@pytest.mark.parametrize(
    ("configured_value", "expected_value"),
    [
        (None, 1),
        (2, 2),
        (24, 24),
    ],
)
def test_expired_access_token_retention_configuration(
    configured_value: int | None,
    expected_value: int,
) -> None:
    """Expired access tokens are retained for one hour by default."""
    overrides: dict[str, object] = {}

    if configured_value is not None:
        overrides["RESTLING_EXPIRED_ACCESS_TOKEN_RETENTION_HOURS"] = configured_value

    settings = make_settings(
        "http://localhost:8000",
        **overrides,
    )

    assert settings.expired_access_token_retention_hours == expected_value


@pytest.mark.parametrize("invalid_value", [0, -1])
def test_expired_access_token_retention_rejects_nonpositive_values(
    invalid_value: int,
) -> None:
    """Expired access-token retention must be at least one hour."""
    with pytest.raises(ValidationError):
        make_settings(
            "http://localhost:8000",
            RESTLING_EXPIRED_ACCESS_TOKEN_RETENTION_HOURS=invalid_value,
        )


def test_password_reset_rate_limits_have_secure_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Password recovery has default abuse-protection limits."""
    monkeypatch.chdir(tmp_path)

    for variable in (
        "RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS",
        "RESTLING_PASSWORD_RESET_EMAIL_HOURLY_LIMIT",
        "RESTLING_PASSWORD_RESET_IP_HOURLY_LIMIT",
    ):
        monkeypatch.delenv(variable, raising=False)

    settings = make_settings("http://localhost:8000")

    assert settings.password_reset_cooldown_seconds == 60
    assert settings.password_reset_email_hourly_limit == 5
    assert settings.password_reset_ip_hourly_limit == 20


def test_password_reset_rate_limits_are_configurable() -> None:
    """Administrators can configure password-recovery limits."""
    settings = make_settings(
        "http://localhost:8000",
        RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS=120,
        RESTLING_PASSWORD_RESET_EMAIL_HOURLY_LIMIT=3,
        RESTLING_PASSWORD_RESET_IP_HOURLY_LIMIT=10,
    )

    assert settings.password_reset_cooldown_seconds == 120
    assert settings.password_reset_email_hourly_limit == 3
    assert settings.password_reset_ip_hourly_limit == 10


@pytest.mark.parametrize(
    "setting",
    [
        "RESTLING_PASSWORD_RESET_COOLDOWN_SECONDS",
        "RESTLING_PASSWORD_RESET_EMAIL_HOURLY_LIMIT",
        "RESTLING_PASSWORD_RESET_IP_HOURLY_LIMIT",
    ],
)
@pytest.mark.parametrize("invalid_value", [0, -1])
def test_password_reset_rate_limits_reject_nonpositive_values(
    setting: str,
    invalid_value: int,
) -> None:
    """Password-recovery rate limits must remain enabled."""
    with pytest.raises(ValidationError) as exc_info:
        make_settings(
            "http://localhost:8000",
            **{setting: invalid_value},
        )

    assert any(
        error["loc"] == (setting,) and error["type"] == "greater_than_equal"
        for error in exc_info.value.errors()
    )


def test_session_recovery_settings_have_secure_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Session-recovery credentials have short lifetimes by default."""
    monkeypatch.chdir(tmp_path)

    for variable in (
        "RESTLING_SESSION_RECOVERY_EXPIRY_MINUTES",
        "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS",
    ):
        monkeypatch.delenv(variable, raising=False)

    settings = make_settings("http://localhost:8000")

    assert settings.session_recovery_expiry_minutes == 5
    assert settings.session_recovery_token_retention_days == 30


@pytest.mark.parametrize(
    ("expiry_minutes", "retention_days"),
    [
        (1, 1),
        (10, 60),
    ],
)
def test_session_recovery_settings_are_configurable(
    monkeypatch: pytest.MonkeyPatch,
    expiry_minutes: int,
    retention_days: int,
) -> None:
    """Administrators can configure recovery expiry and retention."""
    monkeypatch.setenv(
        "RESTLING_SESSION_RECOVERY_EXPIRY_MINUTES",
        str(expiry_minutes),
    )

    monkeypatch.setenv(
        "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS",
        str(retention_days),
    )

    settings = make_settings("http://localhost:8000")

    assert settings.session_recovery_expiry_minutes == expiry_minutes
    assert settings.session_recovery_token_retention_days == retention_days


@pytest.mark.parametrize(
    "setting",
    [
        "RESTLING_SESSION_RECOVERY_EXPIRY_MINUTES",
        "RESTLING_SESSION_RECOVERY_TOKEN_RETENTION_DAYS",
    ],
)
@pytest.mark.parametrize("invalid_value", [0, -1])
def test_session_recovery_settings_reject_nonpositive_values(
    setting: str,
    invalid_value: int,
) -> None:
    """Recovery expiry and retention must be positive integers."""
    with pytest.raises(ValidationError) as exc_info:
        make_settings(
            "http://localhost:8000",
            **{setting: invalid_value},
        )

    assert any(
        error["loc"] == (setting,) and error["type"] == "greater_than_equal"
        for error in exc_info.value.errors()
    )


def test_audit_log_retention_has_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Security audit records are retained for 365 days by default."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(
        "RESTLING_AUDIT_LOG_RETENTION_DAYS",
        raising=False,
    )

    settings = make_settings("http://localhost:8000")

    assert settings.audit_log_retention_days == 365


@pytest.mark.parametrize("retention_days", [1, 90, 730])
def test_audit_log_retention_is_configurable(
    monkeypatch: pytest.MonkeyPatch,
    retention_days: int,
) -> None:
    """Administrators can configure audit-log retention."""
    monkeypatch.setenv(
        "RESTLING_AUDIT_LOG_RETENTION_DAYS",
        str(retention_days),
    )

    settings = make_settings("http://localhost:8000")

    assert settings.audit_log_retention_days == retention_days


@pytest.mark.parametrize("invalid_value", [0, -1])
def test_audit_log_retention_rejects_nonpositive_values(
    invalid_value: int,
) -> None:
    """Audit-log retention must be at least one day."""
    with pytest.raises(ValidationError) as exc_info:
        make_settings(
            "http://localhost:8000",
            RESTLING_AUDIT_LOG_RETENTION_DAYS=invalid_value,
        )

    assert any(
        error["loc"] == ("RESTLING_AUDIT_LOG_RETENTION_DAYS",)
        and error["type"] == "greater_than_equal"
        for error in exc_info.value.errors()
    )
