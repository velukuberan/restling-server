"""HTTP integration tests for administrator account deletion."""

from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import AuditLog, LoginSession, User
from restling_server.users.passwords import hash_password


@pytest.fixture
def accounts(
    api_client: TestClient,
    test_engine: Engine,
) -> dict[str, str]:
    """Create authenticated administrator and ordinary user accounts."""
    key = uuid7().hex
    password = "A secure deletion test passphrase #8472"

    administrator_email = f"deletion-admin-{key}@example.com"
    user_email = f"deletion-user-{key}@example.com"

    with Session(test_engine) as session:
        administrator = User(
            email=administrator_email,
            normalized_email=administrator_email,
            display_name="Deletion Administrator",
            status="active",
            system_role="administrator",
            password_hash=hash_password(password),
        )

        user = User(
            email=user_email,
            normalized_email=user_email,
            display_name="Deletion User",
            status="active",
            system_role="user",
            password_hash=hash_password(password),
        )

        session.add_all([administrator, user])
        session.commit()

        administrator_id = administrator.id
        user_id = user.id

    def login(email: str) -> tuple[str, str]:
        response = api_client.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": password,
            },
        )

        assert response.status_code == 200

        data = response.json()["data"]

        return (
            str(data["access_token"]),
            str(data["refresh_token"]),
        )

    administrator_token, administrator_refresh_token = login(
        administrator_email,
    )

    user_token, user_refresh_token = login(user_email)

    return {
        "administrator_id": str(administrator_id),
        "administrator_email": administrator_email,
        "administrator_token": administrator_token,
        "administrator_refresh_token": administrator_refresh_token,
        "user_id": str(user_id),
        "user_email": user_email,
        "user_token": user_token,
        "user_refresh_token": user_refresh_token,
        "password": password,
    }


def auth(token: str) -> dict[str, str]:
    """Build the Authorization header."""
    return {"Authorization": f"Bearer {token}"}


def test_administrator_deletes_active_user(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """An administrator can permanently delete an active account."""
    user_id = UUID(accounts["user_id"])
    administrator_id = UUID(accounts["administrator_id"])

    response = api_client.delete(
        f"/api/v1/users/{user_id}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None
        assert session.get(User, administrator_id) is not None

        login_sessions = session.scalars(
            select(LoginSession).where(
                LoginSession.user_id == user_id,
            )
        ).all()

        assert login_sessions == []

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].actor_user_id == administrator_id
        assert audit_events[0].event_metadata == {}

    # The administrator's credential must remain valid.
    profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["administrator_token"]),
    )

    assert profile.status_code == 200


@pytest.mark.parametrize(
    "status",
    ["pending", "suspended"],
)
def test_administrator_deletes_inactive_account(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
    status: str,
) -> None:
    """Pending and suspended accounts can also be deleted."""
    user_id = UUID(accounts["user_id"])

    with Session(test_engine) as session:
        with session.begin():
            user = session.get(User, user_id)

            assert user is not None

            user.status = status

            if status == "pending":
                user.password_hash = None

    response = api_client.delete(
        f"/api/v1/users/{user_id}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204
    assert response.content == b""

    with Session(test_engine) as session:
        assert session.get(User, user_id) is None


def test_regular_user_cannot_delete_account(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Ordinary users cannot delete other accounts."""
    administrator_id = UUID(accounts["administrator_id"])

    response = api_client.delete(
        f"/api/v1/users/{administrator_id}",
        headers=auth(accounts["user_token"]),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        assert session.get(User, administrator_id) is not None

        audit_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.deleted",
            )
        )

        assert audit_event is None


def test_regular_user_cannot_delete_own_account(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Account deletion is not an ordinary self-service operation."""
    user_id = UUID(accounts["user_id"])

    response = api_client.delete(
        f"/api/v1/users/{user_id}",
        headers=auth(accounts["user_token"]),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"

    with Session(test_engine) as session:
        assert session.get(User, user_id) is not None


@pytest.mark.parametrize(
    "token",
    [None, "invalid-access-token"],
)
def test_deletion_requires_authentication(
    api_client: TestClient,
    accounts: dict[str, str],
    token: str | None,
) -> None:
    """Missing and invalid access credentials are rejected."""
    headers = auth(token) if token is not None else {}

    response = api_client.delete(
        f"/api/v1/users/{accounts['user_id']}",
        headers=headers,
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHORIZED"
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"


def test_unknown_account_returns_not_found(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Deleting an unknown account returns the agreed error."""
    response = api_client.delete(
        f"/api/v1/users/{uuid7()}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "USER_NOT_FOUND"
    assert response.headers["cache-control"] == "no-store"


def test_regular_user_cannot_enumerate_accounts_through_deletion(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Authorization is checked before revealing target existence."""
    response = api_client.delete(
        f"/api/v1/users/{uuid7()}",
        headers=auth(accounts["user_token"]),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"


def test_last_administrator_cannot_be_deleted(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """The last active administrator must remain in the system."""
    administrator_id = UUID(accounts["administrator_id"])

    response = api_client.delete(
        f"/api/v1/users/{administrator_id}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "LAST_ADMINISTRATOR"
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        administrator = session.get(User, administrator_id)

        assert administrator is not None
        assert administrator.status == "active"
        assert administrator.system_role == "administrator"

    profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["administrator_token"]),
    )

    assert profile.status_code == 200


def test_administrator_can_delete_own_account(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """An administrator can self-delete if another active admin remains."""
    administrator_id = UUID(accounts["administrator_id"])
    second_administrator_id = UUID(accounts["user_id"])

    with Session(test_engine) as session:
        with session.begin():
            second_administrator = session.get(
                User,
                second_administrator_id,
            )

            assert second_administrator is not None

            second_administrator.system_role = "administrator"

    response = api_client.delete(
        f"/api/v1/users/{administrator_id}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204
    assert response.content == b""

    with Session(test_engine) as session:
        assert session.get(User, administrator_id) is None

        second_administrator = session.get(
            User,
            second_administrator_id,
        )

        assert second_administrator is not None
        assert second_administrator.status == "active"
        assert second_administrator.system_role == "administrator"

        audit_event = session.scalar(
            select(AuditLog).where(
                AuditLog.target_user_id == administrator_id,
                AuditLog.action == "user.deleted",
            )
        )

        assert audit_event is not None
        assert audit_event.actor_user_id == administrator_id

    deleted_profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["administrator_token"]),
    )

    assert deleted_profile.status_code == 401

    remaining_profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["user_token"]),
    )

    assert remaining_profile.status_code == 200


def test_deletion_rejects_malformed_user_identifier(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Malformed UUIDs use the existing validation error contract."""
    response = api_client.delete(
        "/api/v1/users/not-a-valid-uuid",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert response.headers["cache-control"] == "no-store"


def test_repeated_deletion_returns_not_found(
    api_client: TestClient,
    test_engine: Engine,
    accounts: dict[str, str],
) -> None:
    """Repeated deletion must not create duplicate audit events."""
    user_id = UUID(accounts["user_id"])
    headers = auth(accounts["administrator_token"])

    first_response = api_client.delete(
        f"/api/v1/users/{user_id}",
        headers=headers,
    )

    assert first_response.status_code == 204

    second_response = api_client.delete(
        f"/api/v1/users/{user_id}",
        headers=headers,
    )

    assert second_response.status_code == 404
    assert second_response.json()["error"]["code"] == "USER_NOT_FOUND"

    with Session(test_engine) as session:
        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.deleted",
            )
        ).all()

        assert len(audit_events) == 1


def test_deleted_user_cannot_authenticate(
    api_client: TestClient,
    accounts: dict[str, str],
) -> None:
    """Deletion invalidates access, refresh and password authentication."""
    response = api_client.delete(
        f"/api/v1/users/{accounts['user_id']}",
        headers=auth(accounts["administrator_token"]),
    )

    assert response.status_code == 204

    profile = api_client.get(
        "/api/v1/users/me",
        headers=auth(accounts["user_token"]),
    )

    assert profile.status_code == 401
    assert profile.json()["error"]["code"] == "UNAUTHORIZED"

    refresh = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": accounts["user_refresh_token"],
        },
    )

    assert refresh.status_code == 401

    login = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": accounts["user_email"],
            "password": accounts["password"],
        },
    )

    assert login.status_code == 401
    assert login.json()["error"]["code"] == "INVALID_CREDENTIALS"
