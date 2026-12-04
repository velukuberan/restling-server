"""HTTP integration tests for administrator-enforced password reset."""

from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import AnyHttpUrl
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.main import app
from restling_server.users.models import (
    AuditLog,
    LoginSession,
    OneTimeToken,
    User,
)
from restling_server.users.passwords import hash_password, verify_password
from restling_server.users.tokens import hash_token


@pytest.fixture
def accounts(
    api_client: TestClient,
    test_engine: Engine,
) -> dict[str, str]:
    """Create an administrator and an active ordinary user."""
    key = uuid7().hex
    password = "A secure mandatory reset test passphrase #8472"

    administrator_email = f"required-reset-admin-{key}@example.com"
    user_email = f"required-reset-user-{key}@example.com"

    with Session(test_engine) as session:
        administrator = User(
            email=administrator_email,
            normalized_email=administrator_email,
            display_name="Mandatory Reset Administrator",
            status="active",
            system_role="administrator",
            password_hash=hash_password(password),
        )

        user = User(
            email=user_email,
            normalized_email=user_email,
            display_name="Mandatory Reset User",
            status="active",
            system_role="user",
            password_hash=hash_password(password),
        )

        session.add_all([administrator, user])
        session.flush()

        administrator_id = administrator.id
        user_id = user.id

        session.commit()

    def login(email: str) -> str:
        response = api_client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )

        assert response.status_code == 200

        return str(response.json()["data"]["access_token"])

    return {
        "administrator_id": str(administrator_id),
        "user_id": str(user_id),
        "administrator_token": login(administrator_email),
        "user_token": login(user_email),
        "user_email": user_email,
        "password": password,
    }


def auth(token: str) -> dict[str, str]:
    """Build the Authorization header."""
    return {"Authorization": f"Bearer {token}"}


def test_administrator_can_require_password_reset(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Mandatory reset restricts the user and revokes existing sessions."""
    user_id = UUID(accounts["user_id"])

    response = api_client.post(
        f"/api/v1/users/{user_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is True

        login_sessions = session.scalars(
            select(LoginSession).where(
                LoginSession.user_id == user_id,
            )
        ).all()

        assert len(login_sessions) == 1

        login_session = login_sessions[0]

        assert login_session.revoked_at is not None
        assert login_session.refresh_token_hash is None
        assert login_session.revocation_reason == "password_reset_required"

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == UUID(accounts["administrator_id"])

    user_profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["user_token"]),
    )

    assert user_profile.status_code == 401

    administrator_profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["administrator_token"]),
    )

    assert administrator_profile.status_code == 200


@pytest.mark.parametrize("token", [None, "invalid-token"])
def test_mandatory_reset_requires_authentication(
    api_client: TestClient,
    accounts: dict[str, str],
    token: str | None,
) -> None:
    """Missing or invalid credentials cannot enforce mandatory reset."""
    headers = auth(token) if token is not None else {}

    response = api_client.post(
        f"/api/v1/users/{accounts['user_id']}/require-password-reset",
        headers=headers,
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHORIZED"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["www-authenticate"] == "Bearer"


def test_regular_user_cannot_require_password_reset(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Ordinary users cannot enforce mandatory reset."""
    response = api_client.post(
        f"/api/v1/users/{accounts['administrator_id']}/require-password-reset",
        headers=auth(accounts["user_token"]),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert response.headers["cache-control"] == "no-store"


def test_regular_user_cannot_enumerate_mandatory_reset_targets(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Unauthorized callers cannot determine target account existence."""
    response = api_client.post(
        f"/api/v1/users/{uuid7()}/require-password-reset",
        headers=auth(accounts["user_token"]),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert response.headers["cache-control"] == "no-store"


def test_mandatory_reset_rejects_unknown_user(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Unknown target accounts return the established not-found response."""
    response = api_client.post(
        f"/api/v1/users/{uuid7()}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "USER_NOT_FOUND"
    assert response.headers["cache-control"] == "no-store"


def test_mandatory_reset_rejects_pending_user(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Pending accounts are not eligible for mandatory password reset."""
    user_id = UUID(accounts["user_id"])

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = "pending"
            user.password_hash = None

    response = api_client.post(
        f"/api/v1/users/{user_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "PASSWORD_RESET_NOT_ALLOWED"
    assert response.headers["cache-control"] == "no-store"


def test_mandatory_reset_preserves_suspended_account_status(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Mandatory reset does not restore a suspended account."""
    user_id = UUID(accounts["user_id"])

    suspension_response = api_client.post(
        f"/api/v1/users/{user_id}/suspend",
        headers=auth(accounts["administrator_token"]),
    )

    assert suspension_response.status_code == 204

    response = api_client.post(
        f"/api/v1/users/{user_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.status == "suspended"
        assert user.password_reset_required is True


def test_last_administrator_cannot_require_own_password_reset(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """The last eligible administrator must remain unrestricted."""
    administrator_id = UUID(accounts["administrator_id"])

    response = api_client.post(
        f"/api/v1/users/{administrator_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "LAST_ADMINISTRATOR"
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        administrator = session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.password_reset_required is False

        denied_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.password_reset_required.denied",
            )
        ).all()

        assert len(denied_events) == 1
        assert denied_events[0].actor_user_id == administrator_id
        assert denied_events[0].event_metadata == {
            "reason": "last_administrator",
        }

    profile_response = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["administrator_token"]),
    )

    assert profile_response.status_code == 200


def test_repeated_mandatory_reset_returns_no_content(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Repeated enforcement succeeds without duplicate state changes."""
    user_id = UUID(accounts["user_id"])

    for _ in range(2):
        response = api_client.post(
            f"/api/v1/users/{user_id}/require-password-reset",
            headers=auth(accounts["administrator_token"]),
        )

        assert response.status_code == 204
        assert response.content == b""
        assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.password_reset_required is True

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(audit_events) == 1


def test_mandatory_reset_rejects_malformed_user_identifier(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Malformed UUIDs use the existing validation error contract."""
    response = api_client.post(
        "/api/v1/users/not-a-valid-uuid/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert response.headers["cache-control"] == "no-store"


def test_mandatory_password_reset_recovery_workflow(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A restricted user can recover access by replacing their password."""
    user_id = UUID(accounts["user_id"])
    administrator_id = UUID(accounts["administrator_id"])

    new_password = "A secure replacement passphrase #9274"

    monkeypatch.setattr(
        app.state.settings,
        "public_url",
        AnyHttpUrl("http://127.0.0.1:8000"),
    )
    monkeypatch.setattr(app.state.settings, "smtp_host", None)
    monkeypatch.setattr(app.state.settings, "smtp_from_email", None)

    original_credentials = {
        "email": accounts["user_email"],
        "password": accounts["password"],
    }

    # Enforce mandatory password reset.
    enforcement_response = api_client.post(
        f"/api/v1/users/{user_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert enforcement_response.status_code == 204

    # The original access credential is immediately invalidated.
    profile_response = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["user_token"]),
    )

    assert profile_response.status_code == 401

    # Correct credentials disclose the mandatory-reset restriction.
    restricted_login = api_client.post(
        "/api/v1/auth/login",
        json=original_credentials,
    )

    assert restricted_login.status_code == 403
    assert restricted_login.json() == {
        "error": {
            "code": "PASSWORD_RESET_REQUIRED",
            "message": "Password reset is required before login.",
        }
    }

    # Issue a separate administrator-assisted recovery credential.
    issuance_response = api_client.post(
        f"/api/v1/users/{user_id}/password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert issuance_response.status_code == 200
    assert issuance_response.headers["cache-control"] == "no-store"

    issuance_data = issuance_response.json()["data"]

    assert issuance_data["delivery"] == "manual"

    reset_url: str = issuance_data["reset_url"]
    raw_token = parse_qs(urlsplit(reset_url).query)["token"][0]

    # Issuing a recovery credential must not clear the restriction.
    restricted_login = api_client.post(
        "/api/v1/auth/login",
        json=original_credentials,
    )

    assert restricted_login.status_code == 403
    assert restricted_login.json()["error"]["code"] == "PASSWORD_RESET_REQUIRED"

    # Repeated enforcement must preserve the newly issued reset token.
    repeated_enforcement = api_client.post(
        f"/api/v1/users/{user_id}/require-password-reset",
        headers=auth(accounts["administrator_token"]),
    )

    assert repeated_enforcement.status_code == 204

    # Complete password recovery using the issued credential.
    recovery_response = api_client.post(
        "/api/v1/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": new_password,
        },
    )

    assert recovery_response.status_code == 200
    assert recovery_response.json() == {"message": "Password reset successfully."}
    assert recovery_response.headers["cache-control"] == "no-store"

    # The original password must no longer authenticate.
    original_login = api_client.post(
        "/api/v1/auth/login",
        json=original_credentials,
    )

    assert original_login.status_code == 401
    assert original_login.json()["error"]["code"] == "INVALID_CREDENTIALS"

    # The replacement password establishes a new login session.
    successful_login = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": accounts["user_email"],
            "password": new_password,
        },
    )

    assert successful_login.status_code == 200

    login_data = successful_login.json()["data"]
    new_access_token: str = login_data["access_token"]

    assert new_access_token != accounts["user_token"]
    assert login_data["refresh_token"]

    profile_response = api_client.get(
        "/api/v1/users/me",
        headers=auth(new_access_token),
    )

    assert profile_response.status_code == 200
    assert profile_response.json()["data"]["email"] == accounts["user_email"]

    # Recovery must not revive previously invalidated credentials.
    original_profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["user_token"]),
    )

    assert original_profile.status_code == 401

    # A consumed recovery credential cannot be reused.
    replay_response = api_client.post(
        "/api/v1/auth/reset-password",
        json={
            "token": raw_token,
            "new_password": "Another replacement passphrase #6385",
        },
    )

    assert replay_response.status_code == 400
    assert replay_response.json()["error"]["code"] == "INVALID_RESET_TOKEN"

    # Verify committed account, credential and audit state.
    with Session(test_engine) as session:
        user = session.get(User, user_id)

        assert user is not None
        assert user.status == "active"
        assert user.password_reset_required is False
        assert user.password_hash is not None
        assert verify_password(new_password, user.password_hash)
        assert not verify_password(
            accounts["password"],
            user.password_hash,
        )

        reset_token = session.scalar(
            select(OneTimeToken).where(
                OneTimeToken.user_id == user_id,
                OneTimeToken.purpose == "password_reset",
                OneTimeToken.token_hash == hash_token(raw_token),
            )
        )

        assert reset_token is not None
        assert reset_token.consumed_at is not None
        assert reset_token.revoked_at is None

        login_sessions = session.scalars(
            select(LoginSession).where(
                LoginSession.user_id == user_id,
            )
        ).all()

        assert len(login_sessions) == 2

        active_sessions = [
            login_session
            for login_session in login_sessions
            if login_session.revoked_at is None
        ]

        revoked_sessions = [
            login_session
            for login_session in login_sessions
            if login_session.revoked_at is not None
        ]

        assert len(active_sessions) == 1
        assert len(revoked_sessions) == 1

        assert active_sessions[0].id == UUID(login_data["session_id"])
        assert revoked_sessions[0].refresh_token_hash is None
        assert revoked_sessions[0].revocation_reason == "password_reset_required"

        enforcement_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_required",
            )
        ).all()

        assert len(enforcement_events) == 1
        assert enforcement_events[0].actor_user_id == administrator_id

        recovery_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.password_reset_completed",
            )
        ).all()

        assert len(recovery_events) == 1
