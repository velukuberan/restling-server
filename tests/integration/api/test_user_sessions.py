"""HTTP integration tests for user session listing."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from uuid6 import uuid7

from restling_server.users.models import AuditLog, LoginSession, User
from restling_server.users.passwords import hash_password


def create_login(
    api_client: TestClient,
    test_engine: Engine,
) -> dict[str, str]:
    """Create an account and obtain real HTTP credentials."""
    email = f"sessions-{uuid7().hex}@example.com"
    password = "A secure session test passphrase #8472"

    with Session(test_engine) as session:
        session.add(
            User(
                email=email,
                normalized_email=email,
                display_name="Session Test User",
                status="active",
                system_role="user",
                password_hash=hash_password(password),
            )
        )
        session.commit()

    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )

    assert response.status_code == 200

    return {
        "email": email,
        "password": password,
        **response.json()["data"],
    }


def test_list_my_active_sessions(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """List two sessions and identify the requesting session."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )
    assert second_response.status_code == 200

    second = second_response.json()["data"]

    response = api_client.get(
        "/api/v1/users/me/sessions",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    sessions = response.json()["data"]

    assert len(sessions) == 2
    assert {item["session_id"] for item in sessions} == {
        first["session_id"],
        second["session_id"],
    }

    current = [item for item in sessions if item["is_current"]]

    assert len(current) == 1
    assert current[0]["session_id"] == first["session_id"]

    for item in sessions:
        assert item["created_at"]
        assert item["expires_at"]
        assert "refresh_token" not in item
        assert "access_token" not in item


def test_session_listing_requires_authentication(
    api_client: TestClient,
) -> None:
    """Unauthenticated requests cannot list sessions."""
    for headers in (
        {},
        {"Authorization": "Bearer invalid-token"},
    ):
        response = api_client.get(
            "/api/v1/users/me/sessions",
            headers=headers,
        )

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "UNAUTHORIZED"


def test_session_listing_excludes_other_users(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """A user cannot view another user's login sessions."""
    first = create_login(api_client, test_engine)
    second = create_login(api_client, test_engine)

    response = api_client.get(
        "/api/v1/users/me/sessions",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )

    assert response.status_code == 200

    session_ids = {item["session_id"] for item in response.json()["data"]}

    assert first["session_id"] in session_ids
    assert second["session_id"] not in session_ids


def test_session_history_filters_and_pagination(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Show active, revoked and expired sessions with stable paging."""
    first = create_login(api_client, test_engine)

    credentials = {
        "email": first["email"],
        "password": first["password"],
    }

    def new_login() -> dict[str, str]:
        response = api_client.post(
            "/api/v1/auth/login",
            json=credentials,
        )
        assert response.status_code == 200
        return response.json()["data"]

    second = new_login()

    logout = api_client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    )
    assert logout.status_code == 204

    third = new_login()

    with Session(test_engine) as session:
        expired = session.get(
            LoginSession,
            UUID(third["session_id"]),
        )
        assert expired is not None

        now = datetime.now(UTC)
        expired.created_at = now - timedelta(days=8)
        expired.expires_at = now - timedelta(days=1)
        session.commit()

    fourth = new_login()

    headers = {"Authorization": f"Bearer {first['access_token']}"}
    url = "/api/v1/users/me/sessions"

    response = api_client.get(url, headers=headers)

    assert response.status_code == 200

    body = response.json()
    assert body["pagination"] == {
        "limit": 25,
        "offset": 0,
        "total": 4,
    }

    sessions = body["data"]

    assert [item["status"] for item in sessions] == [
        "active",
        "active",
        "revoked",
        "expired",
    ]

    assert {item["session_id"] for item in sessions} == {
        first["session_id"],
        second["session_id"],
        third["session_id"],
        fourth["session_id"],
    }

    current = [item for item in sessions if item["is_current"]]
    assert len(current) == 1
    assert current[0]["session_id"] == first["session_id"]

    for status, expected_id in (
        ("revoked", second["session_id"]),
        ("expired", third["session_id"]),
    ):
        filtered = api_client.get(
            url,
            params={"status": status},
            headers=headers,
        )

        assert filtered.status_code == 200
        assert filtered.json()["pagination"]["total"] == 1
        assert filtered.json()["data"][0]["session_id"] == expected_id

    first_page = api_client.get(
        url,
        params={"limit": 1, "offset": 0},
        headers=headers,
    )
    second_page = api_client.get(
        url,
        params={"limit": 1, "offset": 1},
        headers=headers,
    )

    assert first_page.status_code == 200
    assert second_page.status_code == 200

    assert first_page.json()["pagination"]["total"] == 4
    assert second_page.json()["pagination"]["total"] == 4

    assert (
        first_page.json()["data"][0]["session_id"]
        != second_page.json()["data"][0]["session_id"]
    )


def test_session_history_validates_query_parameters(
    api_client: TestClient,
) -> None:
    """Reject unsupported filters and invalid pagination values."""
    url = "/api/v1/users/me/sessions"

    for params in (
        {"status": "unknown"},
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
    ):
        response = api_client.get(url, params=params)

        assert response.status_code == 422
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_delete_owned_session_preserves_history(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Revoking another session preserves the caller and history."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )
    assert second_response.status_code == 200
    second = second_response.json()["data"]

    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}

    url = f"/api/v1/users/me/sessions/{second['session_id']}"

    deleted = api_client.delete(url, headers=first_headers)

    assert deleted.status_code == 204
    assert deleted.content == b""

    assert deleted.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at is not None
        assert stored.revocation_reason == "user_revoked"
        assert stored.refresh_token_hash is None

        user_id = stored.user_id
        original_revoked_at = stored.revoked_at

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == user_id
        assert audit_event.target_user_id == user_id
        assert audit_event.event_metadata == {
            "session_id": second["session_id"],
        }
        assert audit_event.created_at is not None

    # The target credentials must immediately stop working.
    rejected = api_client.get(
        "/api/v1/users/me",
        headers=second_headers,
    )
    assert rejected.status_code == 401

    # The caller remains authenticated.
    profile = api_client.get(
        "/api/v1/users/me",
        headers=first_headers,
    )
    assert profile.status_code == 200

    # The revoked session remains visible in history.
    history = api_client.get(
        "/api/v1/users/me/sessions",
        params={"status": "revoked"},
        headers=first_headers,
    )

    assert history.status_code == 200
    assert second["session_id"] in {
        item["session_id"] for item in history.json()["data"]
    }

    # Revoking the same owned session again succeeds.
    repeated = api_client.delete(url, headers=first_headers)

    assert repeated.status_code == 204

    assert repeated.content == b""
    assert repeated.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at == original_revoked_at
        assert stored.revocation_reason == "user_revoked"
        assert stored.refresh_token_hash is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert len(audit_events) == 1


def test_delete_session_rejects_unknown_target(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Unknown session identifiers must not be revocable."""
    login = create_login(api_client, test_engine)

    response = api_client.delete(
        f"/api/v1/users/me/sessions/{uuid7()}",
        headers={"Authorization": f"Bearer {login['access_token']}"},
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "SESSION_NOT_FOUND"

    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(login["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == stored.user_id,
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert audit_events == []


def test_delete_current_session_invalidates_access(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """A user may revoke their own current session."""
    login = create_login(api_client, test_engine)

    headers = {"Authorization": f"Bearer {login['access_token']}"}

    response = api_client.delete(
        f"/api/v1/users/me/sessions/{login['session_id']}",
        headers=headers,
    )

    assert response.status_code == 204

    profile = api_client.get(
        "/api/v1/users/me",
        headers=headers,
    )

    assert profile.status_code == 401

    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(login["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at is not None
        assert stored.revocation_reason == "user_revoked"
        assert stored.refresh_token_hash is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == stored.user_id,
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == stored.user_id
        assert audit_event.target_user_id == stored.user_id
        assert audit_event.event_metadata == {
            "session_id": login["session_id"],
        }


def test_delete_session_rejects_other_users_session(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Cross-account revocation cannot mutate sessions or create audits."""
    first = create_login(api_client, test_engine)
    second = create_login(api_client, test_engine)

    first_headers = {
        "Authorization": f"Bearer {first['access_token']}",
    }
    second_headers = {
        "Authorization": f"Bearer {second['access_token']}",
    }

    response = api_client.delete(
        f"/api/v1/users/me/sessions/{second['session_id']}",
        headers=first_headers,
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "SESSION_NOT_FOUND"
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        first_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        second_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert first_session is not None
        assert second_session is not None
        assert first_session.revoked_at is None
        assert second_session.revoked_at is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id.in_(
                    [
                        first_session.user_id,
                        second_session.user_id,
                    ]
                ),
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert audit_events == []

    # Both accounts must retain their authenticated access.
    for headers in (first_headers, second_headers):
        profile = api_client.get(
            "/api/v1/users/me",
            headers=headers,
        )

        assert profile.status_code == 200


def test_delete_session_requires_authentication(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Invalid credentials cannot revoke sessions or create audits."""
    login = create_login(api_client, test_engine)

    url = f"/api/v1/users/me/sessions/{login['session_id']}"

    for headers in (
        {},
        {"Authorization": "Bearer invalid-token"},
    ):
        response = api_client.delete(
            url,
            headers=headers,
        )

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "UNAUTHORIZED"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["www-authenticate"] == "Bearer"

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(login["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at is None
        assert stored.revocation_reason is None
        assert stored.refresh_token_hash is not None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == stored.user_id,
                AuditLog.action == "user.session.revoked",
            )
        ).all()

        assert audit_events == []

    profile = api_client.get(
        "/api/v1/users/me",
        headers={
            "Authorization": f"Bearer {login['access_token']}",
        },
    )

    assert profile.status_code == 200


def test_revoke_other_sessions_preserves_current(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Revoke another session without invalidating the caller."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )
    assert second_response.status_code == 200
    second = second_response.json()["data"]

    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}

    response = api_client.post(
        "/api/v1/users/me/sessions/revoke-others",
        headers=first_headers,
    )

    assert response.status_code == 200
    assert response.json() == {"data": {"revoked_count": 1}}
    assert response.headers["cache-control"] == "no-store"

    current_profile = api_client.get(
        "/api/v1/users/me",
        headers=first_headers,
    )
    assert current_profile.status_code == 200

    revoked_profile = api_client.get(
        "/api/v1/users/me",
        headers=second_headers,
    )
    assert revoked_profile.status_code == 401

    history = api_client.get(
        "/api/v1/users/me/sessions",
        headers=first_headers,
    )
    assert history.status_code == 200

    by_id = {item["session_id"]: item for item in history.json()["data"]}

    assert by_id[first["session_id"]]["status"] == "active"
    assert by_id[first["session_id"]]["is_current"] is True
    assert by_id[second["session_id"]]["status"] == "revoked"

    with Session(test_engine) as session:
        current_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        revoked_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert current_session is not None
        assert current_session.revoked_at is None
        assert current_session.refresh_token_hash is not None

        assert revoked_session is not None
        assert revoked_session.revoked_at is not None
        assert revoked_session.revocation_reason == "user_revoked"
        assert revoked_session.refresh_token_hash is None

        user_id = current_session.user_id
        original_revoked_at = revoked_session.revoked_at

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.others_revoked",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == user_id
        assert audit_event.target_user_id == user_id
        assert audit_event.event_metadata == {
            "revoked_count": 1,
        }
        assert audit_event.created_at is not None

        original_audit_id = audit_event.id

    # Repeating a successful operation must not create another audit.
    repeated = api_client.post(
        "/api/v1/users/me/sessions/revoke-others",
        headers=first_headers,
    )

    assert repeated.status_code == 200
    assert repeated.json() == {"data": {"revoked_count": 0}}
    assert repeated.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        revoked_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert revoked_session is not None
        assert revoked_session.revoked_at == original_revoked_at
        assert revoked_session.revocation_reason == "user_revoked"
        assert revoked_session.refresh_token_hash is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.others_revoked",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].id == original_audit_id
        assert audit_events[0].event_metadata == {
            "revoked_count": 1,
        }


def test_revoke_other_sessions_is_repeatable(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Repeated bulk revocation succeeds when no other sessions remain."""
    login = create_login(api_client, test_engine)

    headers = {"Authorization": f"Bearer {login['access_token']}"}

    for _ in range(2):
        response = api_client.post(
            "/api/v1/users/me/sessions/revoke-others",
            headers=headers,
        )

        assert response.status_code == 200
        assert response.json() == {"data": {"revoked_count": 0}}
        assert response.headers["cache-control"] == "no-store"

    profile = api_client.get(
        "/api/v1/users/me",
        headers=headers,
    )
    assert profile.status_code == 200

    with Session(test_engine) as session:
        stored = session.get(
            LoginSession,
            UUID(login["session_id"]),
        )

        assert stored is not None
        assert stored.revoked_at is None
        assert stored.revocation_reason is None
        assert stored.refresh_token_hash is not None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == stored.user_id,
                AuditLog.action == "user.sessions.others_revoked",
            )
        ).all()

        assert audit_events == []


def test_revoke_other_sessions_requires_authentication(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Invalid credentials cannot revoke sessions or create audits."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )

    assert second_response.status_code == 200

    second = second_response.json()["data"]

    url = "/api/v1/users/me/sessions/revoke-others"

    for headers in (
        {},
        {"Authorization": "Bearer invalid-token"},
    ):
        response = api_client.post(
            url,
            headers=headers,
        )

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "UNAUTHORIZED"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["www-authenticate"] == "Bearer"

    with Session(test_engine) as session:
        current_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        other_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert current_session is not None
        assert other_session is not None

        for stored in (current_session, other_session):
            assert stored.revoked_at is None
            assert stored.revocation_reason is None
            assert stored.refresh_token_hash is not None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == current_session.user_id,
                AuditLog.action == "user.sessions.others_revoked",
            )
        ).all()

        assert audit_events == []

    # Both sessions must remain authenticated.
    for login in (first, second):
        profile = api_client.get(
            "/api/v1/users/me",
            headers={
                "Authorization": f"Bearer {login['access_token']}",
            },
        )

        assert profile.status_code == 200


def test_revoke_all_sessions_invalidates_every_session(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Bulk revocation invalidates both current and other sessions."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )
    assert second_response.status_code == 200
    second = second_response.json()["data"]

    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}

    response = api_client.delete(
        "/api/v1/users/me/sessions",
        headers=first_headers,
    )

    assert response.status_code == 204
    assert response.content == b""
    assert response.headers["cache-control"] == "no-store"

    with Session(test_engine) as session:
        first_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        second_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert first_session is not None
        assert second_session is not None

        for stored in (first_session, second_session):
            assert stored.revoked_at is not None
            assert stored.revocation_reason == "user_revoked"
            assert stored.refresh_token_hash is None

        user_id = first_session.user_id
        first_revoked_at = first_session.revoked_at
        second_revoked_at = second_session.revoked_at

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.revoked",
            )
        ).all()

        assert len(audit_events) == 1

        audit_event = audit_events[0]

        assert audit_event.actor_user_id == user_id
        assert audit_event.target_user_id == user_id
        assert audit_event.event_metadata == {
            "revoked_count": 2,
            "revoked_recovery_count": 0,
        }
        assert audit_event.created_at is not None

        original_audit_id = audit_event.id

    for headers in (first_headers, second_headers):
        profile = api_client.get(
            "/api/v1/users/me",
            headers=headers,
        )
        assert profile.status_code == 401

        # Revoked credentials cannot repeat the operation.
        repeated = api_client.delete(
            "/api/v1/users/me/sessions",
            headers=headers,
        )

        assert repeated.status_code == 401
        assert repeated.json()["error"]["code"] == "UNAUTHORIZED"
        assert repeated.headers["cache-control"] == "no-store"
        assert repeated.headers["www-authenticate"] == "Bearer"

    with Session(test_engine) as session:
        first_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        second_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert first_session is not None
        assert second_session is not None

        assert first_session.revoked_at == first_revoked_at
        assert second_session.revoked_at == second_revoked_at

        for stored in (first_session, second_session):
            assert stored.revocation_reason == "user_revoked"
            assert stored.refresh_token_hash is None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == user_id,
                AuditLog.action == "user.sessions.revoked",
            )
        ).all()

        assert len(audit_events) == 1
        assert audit_events[0].id == original_audit_id
        assert audit_events[0].event_metadata == {
            "revoked_count": 2,
            "revoked_recovery_count": 0,
        }

    # Fresh authentication must still work.
    new_login = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )
    assert new_login.status_code == 200

    history = api_client.get(
        "/api/v1/users/me/sessions",
        headers={
            "Authorization": (f"Bearer {new_login.json()['data']['access_token']}")
        },
    )
    assert history.status_code == 200

    by_id = {item["session_id"]: item for item in history.json()["data"]}

    assert by_id[first["session_id"]]["status"] == "revoked"
    assert by_id[second["session_id"]]["status"] == "revoked"


def test_revoke_all_sessions_rejects_invalid_authentication(
    api_client: TestClient,
    test_engine: Engine,
) -> None:
    """Unauthorized requests cannot revoke sessions or create audits."""
    first = create_login(api_client, test_engine)

    second_response = api_client.post(
        "/api/v1/auth/login",
        json={
            "email": first["email"],
            "password": first["password"],
        },
    )

    assert second_response.status_code == 200

    second = second_response.json()["data"]

    url = "/api/v1/users/me/sessions"

    for headers in (
        {},
        {"Authorization": "Bearer invalid-token"},
    ):
        response = api_client.delete(
            url,
            headers=headers,
        )

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "UNAUTHORIZED"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["www-authenticate"] == "Bearer"

    with Session(test_engine) as session:
        first_session = session.get(
            LoginSession,
            UUID(first["session_id"]),
        )
        second_session = session.get(
            LoginSession,
            UUID(second["session_id"]),
        )

        assert first_session is not None
        assert second_session is not None

        for stored in (first_session, second_session):
            assert stored.revoked_at is None
            assert stored.revocation_reason is None
            assert stored.refresh_token_hash is not None

        audit_events = session.scalars(
            select(AuditLog).where(
                AuditLog.target_user_id == first_session.user_id,
                AuditLog.action == "user.sessions.revoked",
            )
        ).all()

        assert audit_events == []

    # Both sessions must remain authenticated.
    for login in (first, second):
        profile = api_client.get(
            "/api/v1/users/me",
            headers={
                "Authorization": f"Bearer {login['access_token']}",
            },
        )

        assert profile.status_code == 200
