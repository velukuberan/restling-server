"""HTTP integration tests for recovery credential invalidation."""

from datetime import UTC, datetime, timedelta
from typing import Literal, cast
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from restling_server.users.models import OneTimeToken, User
from restling_server.users.passwords import hash_password
from restling_server.users.tokens import generate_token, hash_token

EMAIL = "recovery-invalidation@example.com"
ADMIN_EMAIL = "recovery-administrator@example.com"
NEW_EMAIL = "recovery-updated@example.com"

PASSWORD = "A secure session recovery passphrase #8472"
NEW_PASSWORD = "A different secure passphrase #9531"

AUTH_URL = "/api/v1/auth"
USERS_URL = "/api/v1/users"

RECOVERY_URL = f"{AUTH_URL}/session-recovery/sessions"
COMPLETION_URL = f"{AUTH_URL}/session-recovery/complete"


def create_account(
    engine: Engine,
    *,
    email: str = EMAIL,
    system_role: Literal["user", "administrator"] = "user",
) -> UUID:
    """Persist an active account for recovery invalidation testing."""
    with Session(engine) as session:
        with session.begin():
            user = User(
                email=email,
                normalized_email=email.casefold(),
                display_name="Recovery Invalidation Test User",
                status="active",
                system_role=system_role,
                password_hash=hash_password(PASSWORD),
            )

            session.add(user)
            session.flush()

            user_id = user.id

    return user_id


def bearer_headers(token: str) -> dict[str, str]:
    """Construct a bearer authorization header."""
    return {"Authorization": f"Bearer {token}"}


def login(
    client: TestClient,
    *,
    email: str = EMAIL,
    password: str = PASSWORD,
) -> dict[str, str]:
    """Obtain normal session credentials through the HTTP API."""
    response = client.post(
        f"{AUTH_URL}/login",
        json={
            "email": email,
            "password": password,
        },
    )

    assert response.status_code == 200

    data = response.json()["data"]

    return {
        "session_id": cast(str, data["session_id"]),
        "access_token": cast(str, data["access_token"]),
        "refresh_token": cast(str, data["refresh_token"]),
    }


def issue_recovery(
    client: TestClient,
    *,
    email: str = EMAIL,
) -> str:
    """Obtain a restricted recovery credential through login."""
    response = client.post(
        f"{AUTH_URL}/login",
        json={
            "email": email,
            "password": PASSWORD,
        },
    )

    assert response.status_code == 409
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["error"]["code"] == "SESSION_LIMIT_REACHED"

    token = response.json()["recovery"]["token"]

    assert isinstance(token, str)

    return token


def assert_recovery_unauthorized(
    client: TestClient,
    *,
    recovery_token: str,
    target_session_id: str,
) -> None:
    """Verify both recovery endpoints reject invalidated credentials."""
    headers = bearer_headers(recovery_token)

    listing_response = client.get(
        RECOVERY_URL,
        headers=headers,
    )

    completion_response = client.post(
        COMPLETION_URL,
        headers=headers,
        json={
            "revoke_session_id": target_session_id,
        },
    )

    for response in (listing_response, completion_response):
        assert response.status_code == 401
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["www-authenticate"] == "Bearer"

        assert response.json() == {
            "error": {
                "code": "INVALID_RECOVERY_TOKEN",
                "message": "Invalid session recovery credential.",
            }
        }


def assert_recovery_preserved(
    client: TestClient,
    *,
    recovery_token: str,
    expected_session_ids: set[str],
) -> None:
    """Verify that recovery authorization remains usable."""
    response = client.get(
        RECOVERY_URL,
        headers=bearer_headers(recovery_token),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    sessions = response.json()["data"]

    assert isinstance(sessions, list)

    session_items = cast(list[dict[str, object]], sessions)

    actual_session_ids: set[str] = set()

    for item in session_items:
        session_id = item["session_id"]

        assert isinstance(session_id, str)

        actual_session_ids.add(session_id)

    assert actual_session_ids == expected_session_ids


def test_password_change_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Password changes invalidate previously issued recovery credentials."""
    create_account(test_engine)

    first = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{USERS_URL}/me/change-password",
        headers=bearer_headers(first["access_token"]),
        json={
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 204
    assert response.headers["cache-control"] == "no-store"

    replacement = login(
        api_client,
        password=NEW_PASSWORD,
    )

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_password_reset_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Completing a password reset invalidates recovery authorization."""
    user_id = create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    reset_token = generate_token()
    now = datetime.now(UTC)

    with Session(test_engine) as session:
        with session.begin():
            session.add(
                OneTimeToken(
                    user_id=user_id,
                    purpose="password_reset",
                    token_hash=hash_token(reset_token),
                    created_at=now,
                    expires_at=now + timedelta(minutes=15),
                )
            )

    response = api_client.post(
        f"{AUTH_URL}/reset-password",
        json={
            "token": reset_token,
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    replacement = login(
        api_client,
        password=NEW_PASSWORD,
    )

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_suspension_and_restoration_do_not_revive_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Restoration must not revive pre-suspension recovery credentials."""
    create_account(
        test_engine,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        api_client,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(test_engine)

    first = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    administrator_headers = bearer_headers(administrator["access_token"])

    suspension_response = api_client.post(
        f"{USERS_URL}/{user_id}/suspend",
        headers=administrator_headers,
    )

    assert suspension_response.status_code == 204
    assert suspension_response.headers["cache-control"] == "no-store"

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=first["session_id"],
    )

    restoration_response = api_client.post(
        f"{USERS_URL}/{user_id}/restore",
        headers=administrator_headers,
        json={
            "require_password_reset": False,
        },
    )

    assert restoration_response.status_code == 204
    assert restoration_response.headers["cache-control"] == "no-store"

    replacement = login(api_client)

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_email_verification_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Successful email verification invalidates recovery authorization."""
    user_id = create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    verification_token = generate_token()
    now = datetime.now(UTC)

    with Session(test_engine) as session:
        with session.begin():
            session.add(
                OneTimeToken(
                    user_id=user_id,
                    purpose="email_change",
                    token_hash=hash_token(verification_token),
                    pending_email=NEW_EMAIL,
                    created_at=now,
                    expires_at=now + timedelta(minutes=15),
                )
            )

    response = api_client.post(
        f"{AUTH_URL}/verify-email-change",
        json={
            "token": verification_token,
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    replacement = login(
        api_client,
        email=NEW_EMAIL,
    )

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_administrator_email_change_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Administrator email changes invalidate target recovery credentials."""
    create_account(
        test_engine,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        api_client,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.patch(
        f"{USERS_URL}/{user_id}/email",
        headers=bearer_headers(administrator["access_token"]),
        json={
            "email": NEW_EMAIL,
            "current_password": PASSWORD,
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["data"]["email"] == NEW_EMAIL

    replacement = login(
        api_client,
        email=NEW_EMAIL,
    )

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_administrator_revoke_all_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Administrator revoke-all invalidates recovery authorization."""
    create_account(
        test_engine,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        api_client,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(test_engine)

    login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.delete(
        f"{USERS_URL}/{user_id}/sessions",
        headers=bearer_headers(administrator["access_token"]),
    )

    assert response.status_code == 204

    replacement = login(api_client)

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


def test_user_revoke_all_invalidates_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Self-service revoke-all invalidates recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.delete(
        f"{USERS_URL}/me/sessions",
        headers=bearer_headers(first["access_token"]),
    )

    assert response.status_code == 204

    replacement = login(api_client)

    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=replacement["session_id"],
    )


@pytest.mark.parametrize(
    (
        "current_password",
        "new_password",
        "expected_status",
        "expected_code",
        "expected_message",
    ),
    [
        (
            "An incorrect password #9531",
            NEW_PASSWORD,
            400,
            "INVALID_CURRENT_PASSWORD",
            "The current password is incorrect.",
        ),
        (
            PASSWORD,
            PASSWORD,
            422,
            "PASSWORD_UNCHANGED",
            "The new password must differ from the current password.",
        ),
    ],
)
def test_failed_password_change_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
    current_password: str,
    new_password: str,
    expected_status: int,
    expected_code: str,
    expected_message: str,
) -> None:
    """Rejected password changes must preserve recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{USERS_URL}/me/change-password",
        headers=bearer_headers(first["access_token"]),
        json={
            "current_password": current_password,
            "new_password": new_password,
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

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
            second["session_id"],
        },
    )


def test_failed_password_reset_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """An invalid password-reset credential cannot invalidate recovery."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{AUTH_URL}/reset-password",
        json={
            "token": generate_token(),
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": "INVALID_RESET_TOKEN",
            "message": "Invalid or expired password-reset credential.",
        }
    }

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
            second["session_id"],
        },
    )


def test_failed_email_verification_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Invalid email verification cannot invalidate recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{AUTH_URL}/verify-email-change",
        json={
            "token": generate_token(),
        },
    )

    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "error": {
            "code": "INVALID_EMAIL_CHANGE_TOKEN",
            "message": "Invalid or expired email-change credential.",
        }
    }

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
            second["session_id"],
        },
    )


def test_logout_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Logging out one session must preserve recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{AUTH_URL}/logout",
        headers=bearer_headers(first["access_token"]),
    )

    assert response.status_code == 204
    assert response.headers["cache-control"] == "no-store"

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            second["session_id"],
        },
    )

    # Recovery must remain functional below the original session limit.
    completion_response = api_client.post(
        COMPLETION_URL,
        headers=bearer_headers(recovery_token),
        json={
            "revoke_session_id": second["session_id"],
        },
    )

    assert completion_response.status_code == 200
    assert completion_response.headers["cache-control"] == "no-store"

    data = completion_response.json()["data"]

    assert data["session_id"] != second["session_id"]
    assert data["token_type"] == "Bearer"
    assert data["access_token"]
    assert data["refresh_token"]

    # Successful recovery consumes the credential.
    assert_recovery_unauthorized(
        api_client,
        recovery_token=recovery_token,
        target_session_id=data["session_id"],
    )


def test_individual_session_revocation_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Revoking one owned session must not invalidate recovery."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.delete(
        f"{USERS_URL}/me/sessions/{second['session_id']}",
        headers=bearer_headers(first["access_token"]),
    )

    assert response.status_code == 204
    assert response.headers["cache-control"] == "no-store"

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
        },
    )


def test_admin_individual_revocation_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Administrator revocation of one session must preserve recovery."""
    create_account(
        test_engine,
        email=ADMIN_EMAIL,
        system_role="administrator",
    )

    administrator = login(
        api_client,
        email=ADMIN_EMAIL,
    )

    user_id = create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.delete(
        f"{USERS_URL}/{user_id}/sessions/{second['session_id']}",
        headers=bearer_headers(administrator["access_token"]),
    )

    assert response.status_code == 204
    assert response.headers["cache-control"] == "no-store"

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
        },
    )


def test_revoke_other_sessions_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Revoking other sessions must preserve recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{USERS_URL}/me/sessions/revoke-others",
        headers=bearer_headers(first["access_token"]),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    assert response.json() == {
        "data": {
            "revoked_count": 1,
        }
    }

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
        },
    )


def test_refresh_rotation_preserves_recovery(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Normal refresh rotation must preserve recovery authorization."""
    create_account(test_engine)

    first = login(api_client)
    second = login(api_client)

    recovery_token = issue_recovery(api_client)

    response = api_client.post(
        f"{AUTH_URL}/refresh",
        json={
            "refresh_token": first["refresh_token"],
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    data = response.json()["data"]

    assert data["session_id"] == first["session_id"]
    assert data["refresh_token"] != first["refresh_token"]
    assert data["access_token"] != first["access_token"]
    assert data["token_type"] == "Bearer"

    assert_recovery_preserved(
        api_client,
        recovery_token=recovery_token,
        expected_session_ids={
            first["session_id"],
            second["session_id"],
        },
    )
