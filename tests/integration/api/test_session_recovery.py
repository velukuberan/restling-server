"""HTTP integration tests for restricted session recovery."""

from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from restling_server.users.models import (
    LoginSession,
    SessionRecoveryToken,
    User,
)
from restling_server.users.passwords import hash_password
from restling_server.users.tokens import generate_token, hash_token

EMAIL = "session-recovery@example.com"
PASSWORD = "A secure session recovery passphrase #8472"

RECOVERY_URL = "/api/v1/auth/session-recovery/sessions"


def create_account(
    engine: Engine,
    *,
    email: str = EMAIL,
) -> UUID:
    """Persist an active account for recovery testing."""
    with Session(engine) as session:
        with session.begin():
            user = User(
                email=email,
                normalized_email=email.casefold(),
                display_name="Session Recovery Test User",
                status="active",
                system_role="user",
                password_hash=hash_password(PASSWORD),
            )

            session.add(user)
            session.flush()

            user_id = user.id

    return user_id


def login(
    client: TestClient,
    *,
    email: str = EMAIL,
) -> dict[str, str]:
    """Obtain normal session credentials through the HTTP API."""
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": PASSWORD,
        },
    )

    assert response.status_code == 200

    data = response.json()["data"]

    return {
        "session_id": cast(str, data["session_id"]),
        "access_token": cast(str, data["access_token"]),
        "refresh_token": cast(str, data["refresh_token"]),
    }


def issue_recovery(client: TestClient) -> str:
    """Obtain a recovery credential through the HTTP login endpoint."""
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": EMAIL,
            "password": PASSWORD,
        },
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "SESSION_LIMIT_REACHED"

    token = response.json()["recovery"]["token"]

    assert isinstance(token, str)

    return token


def bearer_headers(token: str) -> dict[str, str]:
    """Construct a bearer authorization header."""
    return {"Authorization": f"Bearer {token}"}


def assert_recovery_unauthorized(
    client: TestClient,
    *,
    headers: dict[str, str],
) -> None:
    """Verify the generic recovery authentication error contract."""
    response = client.get(
        RECOVERY_URL,
        headers=headers,
    )

    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["www-authenticate"] == "Bearer"

    assert response.json() == {
        "error": {
            "code": "INVALID_RECOVERY_TOKEN",
            "message": "Invalid session recovery credential.",
        }
    }


def test_recovery_lists_own_active_sessions(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Recovery returns only safe metadata for owned active sessions."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    other_email = "other-recovery-user@example.com"

    create_account(test_engine, email=other_email)
    foreign = login(api_client, email=other_email)

    recovery_token = issue_recovery(api_client)

    response = api_client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    payload = response.json()

    assert set(payload) == {"data"}

    results = payload["data"]

    assert len(results) == 2

    session_ids = {item["session_id"] for item in results}

    assert session_ids == {
        first["session_id"],
        second["session_id"],
    }

    assert foreign["session_id"] not in session_ids

    for item in results:
        assert set(item) == {
            "session_id",
            "created_at",
            "expires_at",
            "last_used_at",
            "login_ip",
            "last_seen_ip",
            "machine_name",
            "is_current",
        }

        assert item["is_current"] is False

        created_at = datetime.fromisoformat(item["created_at"])
        expires_at = datetime.fromisoformat(item["expires_at"])

        assert expires_at > created_at


@pytest.mark.parametrize(
    "session_state",
    ["revoked", "expired"],
)
def test_recovery_excludes_inactive_sessions(
    api_client: TestClient,
    test_engine: Engine,
    session_state: str,
) -> None:
    """Inactive sessions must not appear in the recovery response."""
    create_account(test_engine)

    active = login(api_client)
    inactive = login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            stored = session.get(
                LoginSession,
                UUID(inactive["session_id"]),
            )

            assert stored is not None

            now = datetime.now(UTC)

            if session_state == "revoked":
                stored.refresh_token_hash = None
                stored.revoked_at = now
                stored.revocation_reason = "logout"
            else:
                stored.created_at = now - timedelta(days=8)
                stored.expires_at = now - timedelta(days=1)

    response = api_client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    results = response.json()["data"]

    assert len(results) == 1
    assert results[0]["session_id"] == active["session_id"]
    assert results[0]["is_current"] is False


def test_recovery_returns_empty_session_list(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """A valid recovery credential may have no active sessions left."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            for result in (first, second):
                stored = session.get(
                    LoginSession,
                    UUID(result["session_id"]),
                )

                assert stored is not None

                stored.refresh_token_hash = None
                stored.revoked_at = datetime.now(UTC)
                stored.revocation_reason = "logout"

    response = api_client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"data": []}


@pytest.mark.parametrize(
    "authorization",
    [
        None,
        "",
        "Bearer",
        "Basic invalid-token",
        "Bearer invalid-token",
        "Bearer " + "A" * 43,
    ],
)
def test_recovery_rejects_invalid_authorization(
    api_client: TestClient,
    authorization: str | None,
) -> None:
    """Missing or invalid bearer authorization is rejected generically."""
    headers: dict[str, str] = {}

    if authorization is not None:
        headers["Authorization"] = authorization

    assert_recovery_unauthorized(
        api_client,
        headers=headers,
    )


@pytest.mark.parametrize(
    "token_state",
    ["expired", "consumed", "revoked"],
)
def test_recovery_rejects_unusable_credentials(
    api_client: TestClient,
    test_engine: Engine,
    token_state: str,
) -> None:
    """Expired and terminal credentials cannot authorize recovery."""
    create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            stored = session.scalar(
                select(SessionRecoveryToken).where(
                    SessionRecoveryToken.token_hash == hash_token(recovery_token)
                )
            )

            assert stored is not None

            now = datetime.now(UTC)

            if token_state == "expired":
                stored.created_at = now - timedelta(minutes=10)
                stored.expires_at = now - timedelta(minutes=5)
            elif token_state == "consumed":
                stored.consumed_at = now
            else:
                stored.revoked_at = now

    assert_recovery_unauthorized(
        api_client,
        headers=bearer_headers(recovery_token),
    )


@pytest.mark.parametrize(
    ("status", "password_reset_required"),
    [
        ("suspended", False),
        ("active", True),
    ],
)
def test_recovery_rejects_ineligible_accounts(
    api_client: TestClient,
    test_engine: Engine,
    status: str,
    password_reset_required: bool,
) -> None:
    """Account eligibility must be enforced when recovery is requested."""
    user_id = create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = status
            user.password_reset_required = password_reset_required

    assert_recovery_unauthorized(
        api_client,
        headers=bearer_headers(recovery_token),
    )


@pytest.mark.parametrize(
    "credential_type",
    ["access", "refresh", "unknown"],
)
def test_recovery_rejects_other_credential_types(
    api_client: TestClient,
    test_engine: Engine,
    credential_type: str,
) -> None:
    """Normal credentials cannot access the restricted recovery endpoint."""
    create_account(test_engine)

    original = login(api_client)
    login(api_client)

    issue_recovery(api_client)

    if credential_type == "access":
        token = original["access_token"]
    elif credential_type == "refresh":
        token = original["refresh_token"]
    else:
        token = generate_token()

    assert_recovery_unauthorized(
        api_client,
        headers=bearer_headers(token),
    )


def test_recovery_listing_does_not_consume_credential(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Repeated listing preserves the recovery credential and its expiry."""
    user_id = create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        stored = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored is not None

        token_id = stored.id
        original_created_at = stored.created_at
        original_expiry = stored.expires_at

    for _ in range(2):
        response = api_client.get(
            RECOVERY_URL,
            headers=bearer_headers(recovery_token),
        )

        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"

        assert {item["session_id"] for item in response.json()["data"]} == {
            first["session_id"],
            second["session_id"],
        }

    with Session(test_engine) as session:
        stored = session.get(
            SessionRecoveryToken,
            token_id,
        )

        assert stored is not None
        assert stored.user_id == user_id
        assert stored.token_hash == hash_token(recovery_token)
        assert stored.created_at == original_created_at
        assert stored.expires_at == original_expiry
        assert stored.consumed_at is None
        assert stored.revoked_at is None

    # Existing login credentials must remain usable.
    for result in (first, second):
        response = api_client.get(
            "/api/v1/users/me",
            headers=bearer_headers(result["access_token"]),
        )

        assert response.status_code == 200
        assert response.json()["data"]["email"] == EMAIL
