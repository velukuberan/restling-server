"""HTTP integration tests for restricted session recovery."""

from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.core.config import Settings
from restling_server.main import app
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
COMPLETION_URL = "/api/v1/auth/session-recovery/complete"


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


def assert_completion_error(
    client: TestClient,
    *,
    headers: dict[str, str],
    target_session_id: str,
    status_code: int,
    error_code: str,
    message: str,
) -> None:
    """Verify the recovery completion error contract."""
    response = client.post(
        COMPLETION_URL,
        headers=headers,
        json={
            "revoke_session_id": target_session_id,
        },
    )

    assert response.status_code == status_code
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": error_code,
            "message": message,
        }
    }

    if status_code == 401:
        assert response.headers["www-authenticate"] == "Bearer"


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


def test_recovery_completion_returns_usable_credentials(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Complete the full recovery workflow through the HTTP API."""
    user_id = create_account(test_engine)

    unaffected = login(api_client)
    original = login(api_client)

    recovery_token = issue_recovery(api_client)

    listing = api_client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert listing.status_code == 200

    assert {item["session_id"] for item in listing.json()["data"]} == {
        unaffected["session_id"],
        original["session_id"],
    }

    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": original["session_id"],
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    payload = response.json()

    assert set(payload) == {"data"}

    data = payload["data"]

    assert set(data) == {
        "access_token",
        "refresh_token",
        "token_type",
        "expires_in",
        "refresh_expires_at",
        "session_id",
    }

    assert data["token_type"] == "Bearer"
    assert 0 < data["expires_in"] <= 900
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["access_token"] != data["refresh_token"]

    assert data["access_token"] != original["access_token"]
    assert data["refresh_token"] != original["refresh_token"]

    assert data["session_id"] != original["session_id"]
    assert data["session_id"] != unaffected["session_id"]

    replacement_id = UUID(data["session_id"])
    replacement_access = cast(str, data["access_token"])
    replacement_refresh = cast(str, data["refresh_token"])

    assert replacement_id.version == 7

    refresh_expires_at = datetime.fromisoformat(data["refresh_expires_at"])

    assert refresh_expires_at > datetime.now(UTC)

    # The replacement and unaffected sessions remain usable.
    for access_token in (
        replacement_access,
        unaffected["access_token"],
    ):
        profile = api_client.get(
            "/api/v1/users/me",
            headers=bearer_headers(access_token),
        )

        assert profile.status_code == 200
        assert profile.json()["data"]["email"] == EMAIL

    # The revoked session's access credential is no longer usable.
    profile = api_client.get(
        "/api/v1/users/me",
        headers=bearer_headers(original["access_token"]),
    )

    assert profile.status_code == 401

    # The revoked session's refresh credential is also unusable.
    refresh = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": original["refresh_token"],
        },
    )

    assert refresh.status_code == 401
    assert refresh.json()["error"]["code"] == "INVALID_REFRESH_TOKEN"

    # The replacement refresh credential works normally.
    refresh = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": replacement_refresh,
        },
    )

    assert refresh.status_code == 200
    assert refresh.json()["data"]["session_id"] == str(replacement_id)

    assert refresh.json()["data"]["refresh_token"] != replacement_refresh

    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 3

        assert {item.id for item in sessions if item.revoked_at is None} == {
            UUID(unaffected["session_id"]),
            replacement_id,
        }

        revoked = session.get(
            LoginSession,
            UUID(original["session_id"]),
        )

        assert revoked is not None
        assert revoked.revoked_at is not None
        assert revoked.revocation_reason == "session_recovery"
        assert revoked.refresh_token_hash is None

        stored_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored_token is not None
        assert stored_token.consumed_at is not None
        assert stored_token.revoked_at is None

    # A subsequent normal login must still encounter the session limit.
    issue_recovery(api_client)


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
def test_completion_rejects_invalid_authorization(
    api_client: TestClient,
    authorization: str | None,
) -> None:
    """Completion requires a valid restricted bearer credential."""
    headers: dict[str, str] = {}

    if authorization is not None:
        headers["Authorization"] = authorization

    assert_completion_error(
        api_client,
        headers=headers,
        target_session_id=str(uuid7()),
        status_code=401,
        error_code="INVALID_RECOVERY_TOKEN",
        message="Invalid session recovery credential.",
    )


@pytest.mark.parametrize(
    "token_state",
    ["expired", "consumed", "revoked"],
)
def test_completion_rejects_unusable_credentials(
    api_client: TestClient,
    test_engine: Engine,
    token_state: str,
) -> None:
    """Expired and terminal credentials cannot authorize replacement."""
    create_account(test_engine)

    original = login(api_client)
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

    assert_completion_error(
        api_client,
        headers=bearer_headers(recovery_token),
        target_session_id=original["session_id"],
        status_code=401,
        error_code="INVALID_RECOVERY_TOKEN",
        message="Invalid session recovery credential.",
    )


@pytest.mark.parametrize(
    "credential_type",
    ["access", "refresh"],
)
def test_completion_rejects_normal_credentials(
    api_client: TestClient,
    test_engine: Engine,
    credential_type: str,
) -> None:
    """Normal authentication credentials cannot authorize recovery."""
    create_account(test_engine)

    original = login(api_client)
    login(api_client)

    issue_recovery(api_client)

    if credential_type == "access":
        token = original["access_token"]
    else:
        token = original["refresh_token"]

    assert_completion_error(
        api_client,
        headers=bearer_headers(token),
        target_session_id=original["session_id"],
        status_code=401,
        error_code="INVALID_RECOVERY_TOKEN",
        message="Invalid session recovery credential.",
    )


@pytest.mark.parametrize(
    ("status", "password_reset_required"),
    [
        ("suspended", False),
        ("active", True),
    ],
)
def test_completion_rejects_ineligible_accounts(
    api_client: TestClient,
    test_engine: Engine,
    status: str,
    password_reset_required: bool,
) -> None:
    """Recovery completion revalidates account eligibility."""
    user_id = create_account(test_engine)

    original = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = status
            user.password_reset_required = password_reset_required

    assert_completion_error(
        api_client,
        headers=bearer_headers(recovery_token),
        target_session_id=original["session_id"],
        status_code=401,
        error_code="INVALID_RECOVERY_TOKEN",
        message="Invalid session recovery credential.",
    )


@pytest.mark.parametrize(
    "target_type",
    ["unknown", "foreign"],
)
def test_completion_rejects_unowned_sessions(
    api_client: TestClient,
    test_engine: Engine,
    target_type: str,
) -> None:
    """Recovery cannot replace an unknown or foreign session."""
    create_account(test_engine)

    original = login(api_client)
    login(api_client)

    foreign_email = "foreign-recovery@example.com"

    create_account(test_engine, email=foreign_email)

    foreign = login(api_client, email=foreign_email)

    recovery_token = issue_recovery(api_client)

    if target_type == "unknown":
        target_session_id = str(uuid7())
    else:
        target_session_id = foreign["session_id"]

    assert_completion_error(
        api_client,
        headers=bearer_headers(recovery_token),
        target_session_id=target_session_id,
        status_code=404,
        error_code="SESSION_NOT_FOUND",
        message="Session not found.",
    )

    # The foreign session must remain usable.
    profile = api_client.get(
        "/api/v1/users/me",
        headers=bearer_headers(foreign["access_token"]),
    )

    assert profile.status_code == 200
    assert profile.json()["data"]["email"] == foreign_email

    # Failed selection must not consume the recovery credential.
    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": original["session_id"],
        },
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "session_state",
    ["revoked", "expired"],
)
def test_completion_rejects_inactive_sessions(
    api_client: TestClient,
    test_engine: Engine,
    session_state: str,
) -> None:
    """An inactive selected session cannot authorize replacement."""
    create_account(test_engine)

    unaffected = login(api_client)
    original = login(api_client)

    recovery_token = issue_recovery(api_client)

    with Session(test_engine) as session:
        with session.begin():
            stored = session.get(
                LoginSession,
                UUID(original["session_id"]),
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

    assert_completion_error(
        api_client,
        headers=bearer_headers(recovery_token),
        target_session_id=original["session_id"],
        status_code=409,
        error_code="SESSION_NOT_ACTIVE",
        message="Selected session is no longer active.",
    )

    # The credential remains valid after an unsuccessful selection.
    listing = api_client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert listing.status_code == 200

    assert {item["session_id"] for item in listing.json()["data"]} == {
        unaffected["session_id"],
    }


def test_completion_respects_reduced_session_limit(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Completion must respect the currently configured session limit."""
    user_id = create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    settings = cast(Settings, app.state.settings)

    reduced_settings = settings.model_copy(update={"max_active_sessions": 1})

    app.state.settings = reduced_settings

    try:
        assert_completion_error(
            api_client,
            headers=bearer_headers(recovery_token),
            target_session_id=first["session_id"],
            status_code=409,
            error_code="SESSION_LIMIT_REACHED",
            message="Maximum active sessions reached.",
        )
    finally:
        app.state.settings = settings

    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 2

        assert {item.id for item in sessions if item.revoked_at is None} == {
            UUID(first["session_id"]),
            UUID(second["session_id"]),
        }

        stored_token = session.scalar(
            select(SessionRecoveryToken).where(
                SessionRecoveryToken.token_hash == hash_token(recovery_token)
            )
        )

        assert stored_token is not None
        assert stored_token.consumed_at is None
        assert stored_token.revoked_at is None

    # Restoring the configuration permits the original replacement.
    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": first["session_id"],
        },
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"revoke_session_id": None},
        {"revoke_session_id": ""},
        {"revoke_session_id": "invalid-uuid"},
        {"revoke_session_id": 123},
        {"revoke_session_id": []},
        {"revoke_session_id": {}},
        {
            "revoke_session_id": str(uuid7()),
            "user_id": str(uuid7()),
        },
    ],
)
def test_completion_rejects_invalid_request_data(
    api_client: TestClient,
    test_engine: Engine,
    payload: dict[str, object],
) -> None:
    """Malformed requests cannot modify recovery or session state."""
    create_account(test_engine)

    original = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json=payload,
    )

    assert response.status_code == 422
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": "VALIDATION_ERROR",
            "message": "Invalid request data.",
        }
    }

    # Request validation failure must not consume the credential.
    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": original["session_id"],
        },
    )

    assert response.status_code == 200


def test_completion_rejects_missing_request_body(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Completion requires a request body identifying the selected session."""
    create_account(test_engine)

    original = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
    )

    assert response.status_code == 422
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": "VALIDATION_ERROR",
            "message": "Invalid request data.",
        }
    }

    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": original["session_id"],
        },
    )

    assert response.status_code == 200


def test_completed_recovery_credential_cannot_be_reused(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """A consumed credential cannot list or replace another session."""
    user_id = create_account(test_engine)

    unaffected = login(api_client)
    original = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": original["session_id"],
        },
    )

    assert response.status_code == 200

    replacement_id = UUID(response.json()["data"]["session_id"])

    # Attempt a second completion with the consumed credential.
    assert_completion_error(
        api_client,
        headers=bearer_headers(recovery_token),
        target_session_id=unaffected["session_id"],
        status_code=401,
        error_code="INVALID_RECOVERY_TOKEN",
        message="Invalid session recovery credential.",
    )

    # Consumed credentials must also be rejected by session listing.
    assert_recovery_unauthorized(
        api_client,
        headers=bearer_headers(recovery_token),
    )

    with Session(test_engine) as session:
        sessions = session.scalars(
            select(LoginSession).where(LoginSession.user_id == user_id)
        ).all()

        assert len(sessions) == 3

        assert {item.id for item in sessions if item.revoked_at is None} == {
            UUID(unaffected["session_id"]),
            replacement_id,
        }

    # The failed replay must not revoke the unaffected session.
    profile = api_client.get(
        "/api/v1/users/me",
        headers=bearer_headers(unaffected["access_token"]),
    )

    assert profile.status_code == 200
