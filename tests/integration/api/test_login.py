"""HTTP integration tests for password login."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import AuditLog, User
from restling_server.users.passwords import hash_password


def create_test_user(
    engine: Engine,
    *,
    email: str,
    password: str,
    status: str = "active",
    password_reset_required: bool = False,
) -> None:
    """Persist a test account with genuine password hashing."""
    with Session(engine) as session:
        user = User(
            email=email,
            normalized_email=email,
            display_name="Login Test User",
            status=status,
            system_role="user",
            password_hash=(hash_password(password) if status != "pending" else None),
            password_reset_required=password_reset_required,
        )

        session.add(user)
        session.commit()


def test_login_returns_credentials(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Successful login creates usable access credentials."""
    email = f"login-{uuid7().hex}@example.com"
    password = "A secure login passphrase #8472"

    create_test_user(
        test_engine,
        email=email,
        password=password,
    )

    response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": email.upper(),
            "password": password,
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    data = response.json()["data"]

    assert data["token_type"] == "Bearer"
    assert data["expires_in"] == 900
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["access_token"] != data["refresh_token"]
    assert data["session_id"]
    assert data["refresh_expires_at"]

    profile_response = api_client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {data['access_token']}"},
    )

    assert profile_response.status_code == 200
    assert profile_response.json()["data"]["email"] == email

    with Session(test_engine) as session:
        user = session.scalar(select(User).where(User.normalized_email == email))
        assert user is not None
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 1
        assert audits[0].action == "user.login.succeeded"
        assert audits[0].actor_user_id == user.id
        assert audits[0].target_user_id == user.id
        assert audits[0].event_metadata == {"session_id": data["session_id"]}


def test_login_rejects_invalid_credentials(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Unknown users and incorrect passwords are rejected generically."""
    email = f"invalid-{uuid7().hex}@example.com"
    password = "Another secure passphrase #8472"

    create_test_user(
        test_engine,
        email=email,
        password=password,
    )

    for attempted_email, attempted_password in (
        (email, "incorrect-password"),
        ("unknown@example.com", password),
    ):
        response = api_client.post(
            "/api/v1/auth/login",
            json={
                "email": attempted_email,
                "password": attempted_password,
            },
        )

        assert response.status_code == 401
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "error": {
                "code": "INVALID_CREDENTIALS",
                "message": "Invalid email address or password.",
            }
        }

    with Session(test_engine) as session:
        user = session.scalar(select(User).where(User.normalized_email == email))
        assert user is not None
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 2
        assert {audit.target_user_id for audit in audits} == {user.id, None}
        for audit in audits:
            assert audit.action == "user.login.failed"
            assert audit.actor_user_id is None
            assert audit.event_metadata == {"reason": "invalid_credentials"}


def test_login_rejects_pending_account(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Pending accounts cannot authenticate."""
    email = f"pending-{uuid7().hex}@example.com"

    create_test_user(
        test_engine,
        email=email,
        password="A secure pending passphrase #8472",
        status="pending",
    )

    response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": "A secure pending passphrase #8472",
        },
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_login_enforces_session_limit(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Session-limit recovery must not create normal login credentials."""
    email = f"limit-{uuid7().hex}@example.com"
    password = "A secure session passphrase #8472"

    create_test_user(
        test_engine,
        email=email,
        password=password,
    )

    credentials = {
        "email": email,
        "password": password,
    }

    first = api_client.post("/api/v1/auth/login", json=credentials)
    second = api_client.post("/api/v1/auth/login", json=credentials)
    third = api_client.post("/api/v1/auth/login", json=credentials)

    assert first.status_code == 200
    assert second.status_code == 200
    assert third.status_code == 409
    assert third.headers["cache-control"] == "no-store"

    payload = third.json()

    assert set(payload) == {"error", "recovery"}

    assert payload["error"] == {
        "code": "SESSION_LIMIT_REACHED",
        "message": "Maximum active sessions reached.",
    }

    recovery = payload["recovery"]

    assert set(recovery) == {"token", "expires_in"}
    assert isinstance(recovery["token"], str)
    assert recovery["token"]
    assert recovery["expires_in"] == 300

    first_data = first.json()["data"]
    second_data = second.json()["data"]

    assert first_data["session_id"] != second_data["session_id"]

    # Recovery credentials must not be normal login credentials.
    for data in (first_data, second_data):
        assert recovery["token"] != data["access_token"]
        assert recovery["token"] != data["refresh_token"]

    # Recovery credentials cannot authenticate protected endpoints.
    profile_response = api_client.get(
        "/api/v1/users/me",
        headers={
            "Authorization": f"Bearer {recovery['token']}",
        },
    )

    assert profile_response.status_code == 401

    # Recovery credentials cannot be exchanged for normal credentials.
    refresh_response = api_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": recovery["token"]},
    )

    assert refresh_response.status_code == 401

    # Existing access credentials must remain usable.
    for data in (first_data, second_data):
        response = api_client.get(
            "/api/v1/users/me",
            headers={
                "Authorization": f"Bearer {data['access_token']}",
            },
        )

        assert response.status_code == 200
        assert response.json()["data"]["email"] == email

    # An incorrect password cannot obtain a recovery credential.
    rejected = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": "incorrect-password",
        },
    )

    assert rejected.status_code == 401
    assert rejected.headers["cache-control"] == "no-store"

    assert rejected.json() == {
        "error": {
            "code": "INVALID_CREDENTIALS",
            "message": "Invalid email address or password.",
        }
    }

    with Session(test_engine) as session:
        user = session.scalar(select(User).where(User.normalized_email == email))
        assert user is not None
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 4
        successes = [
            audit for audit in audits if audit.action == "user.login.succeeded"
        ]
        assert len(successes) == 2
        assert {audit.event_metadata["session_id"] for audit in successes} == {
            first_data["session_id"],
            second_data["session_id"],
        }
        restricted = [
            audit
            for audit in audits
            if audit.action == "user.login.session_limit_reached"
        ]
        assert len(restricted) == 1
        assert restricted[0].actor_user_id == user.id
        assert restricted[0].target_user_id == user.id
        assert restricted[0].event_metadata == {
            "active_session_count": 2,
            "max_active_sessions": 2,
        }
        failed = [audit for audit in audits if audit.action == "user.login.failed"]
        assert len(failed) == 1
        assert failed[0].actor_user_id is None
        assert failed[0].target_user_id == user.id
        assert failed[0].event_metadata == {"reason": "invalid_credentials"}


def test_login_validates_request_body(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Malformed or unsupported login input is rejected."""
    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": "user@example.com"},
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"

    unsupported_field = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": "user@example.com",
            "password": "A secure test passphrase #8472",
            "machine_name": "not-supported-yet",
        },
    )

    assert unsupported_field.status_code == 422

    with Session(test_engine) as session:
        assert session.scalars(select(AuditLog)).all() == []


@pytest.mark.parametrize(
    (
        "status",
        "password_reset_required",
        "correct_password",
        "expected_status",
        "expected_code",
        "expected_message",
    ),
    [
        (
            "active",
            True,
            True,
            403,
            "PASSWORD_RESET_REQUIRED",
            "Password reset is required before login.",
        ),
        (
            "active",
            True,
            False,
            401,
            "INVALID_CREDENTIALS",
            "Invalid email address or password.",
        ),
        (
            "suspended",
            True,
            True,
            401,
            "INVALID_CREDENTIALS",
            "Invalid email address or password.",
        ),
        (
            "suspended",
            True,
            False,
            401,
            "INVALID_CREDENTIALS",
            "Invalid email address or password.",
        ),
        (
            "suspended",
            False,
            True,
            401,
            "INVALID_CREDENTIALS",
            "Invalid email address or password.",
        ),
    ],
)
def test_login_preserves_account_restriction_response_contract(
    api_client: TestClient,
    test_engine: Engine,
    status: str,
    password_reset_required: bool,
    correct_password: bool,
    expected_status: int,
    expected_code: str,
    expected_message: str,
) -> None:
    """Account restrictions must not disclose information prematurely."""
    email = f"restricted-login-{uuid7().hex}@example.com"
    password = "A secure restricted login passphrase #8472"

    create_test_user(
        test_engine,
        email=email,
        password=password,
        status=status,
        password_reset_required=password_reset_required,
    )

    response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": (
                password if correct_password else "An incorrect passphrase #9382"
            ),
        },
    )

    assert response.status_code == expected_status
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": expected_code,
            "message": expected_message,
        }
    }

    with Session(test_engine) as session:
        user = session.scalar(select(User).where(User.normalized_email == email))
        assert user is not None
        audits = session.scalars(select(AuditLog)).all()
        assert len(audits) == 1
        audit = audits[0]
        assert audit.target_user_id == user.id
        if expected_status == 403:
            assert audit.action == "user.login.password_reset_required"
            assert audit.actor_user_id == user.id
            assert audit.event_metadata == {}
        else:
            assert audit.action == "user.login.failed"
            assert audit.actor_user_id is None
            assert audit.event_metadata == {"reason": "invalid_credentials"}
