"""HTTP routes for user authentication and activation."""

from datetime import UTC, datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Query,
    Request,
    Response,
)
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session, sessionmaker

from restling_server.core.client_ip import (
    ClientIPResolutionError,
    resolve_client_ip,
)
from restling_server.core.config import Settings
from restling_server.core.dependencies import get_db_session
from restling_server.users.activation_links import (
    ActivationURLNotConfiguredError,
    build_activation_url,
)
from restling_server.users.dependencies import CurrentUser
from restling_server.users.email_change import (
    confirm_email_change,
    request_email_change_verification,
)
from restling_server.users.email_change_email import EmailChangeDeliveryError
from restling_server.users.email_change_links import (
    EmailChangeURLNotConfiguredError,
)
from restling_server.users.invitation_email import InvitationDeliveryError
from restling_server.users.invitations import (
    deliver_activation_invitation,
    deliver_corrected_activation_invitation,
    prepare_activation_invitation,
)
from restling_server.users.password_recovery import (
    process_password_recovery_task,
)
from restling_server.users.password_reset_links import (
    PasswordResetURLNotConfiguredError,
)
from restling_server.users.schemas import (
    ActivateUserRequest,
    ActivateUserResponse,
    AdminChangeUserEmailRequest,
    AdministratorPasswordResetData,
    AdministratorPasswordResetResponse,
    ChangePasswordRequest,
    CompleteSessionRecoveryRequest,
    CorrectPendingEmailRequest,
    CreateUserRequest,
    CreateUserResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    LoginResponse,
    LoginTokenData,
    PaginationDetail,
    RefreshTokenRequest,
    ReissueInvitationRequest,
    ReissueInvitationResponse,
    RequestEmailChangeRequest,
    ResetPasswordRequest,
    ResetPasswordResponse,
    RestoreUserRequest,
    RevokeOtherSessionsData,
    RevokeOtherSessionsResponse,
    SessionRecoverySessionDetail,
    SessionRecoverySessionsResponse,
    UpdateUserProfileRequest,
    UserDetail,
    UserDetailResponse,
    UserInvitationDetail,
    UserSessionDetail,
    UserSessionsResponse,
    UsersResponse,
    UserSummary,
    VerifyEmailChangeRequest,
)
from restling_server.users.service import (
    AdministratorEmailChangeNotAllowedError,
    AdministratorPasswordResetNotAllowedError,
    AdministratorProfileUpdateNotAllowedError,
    AdministratorSessionAccessNotAllowedError,
    EmailAlreadyExistsError,
    EmailChangeNotAllowedError,
    EmailChangeRateLimitedError,
    EmailUnchangedError,
    InvalidActivationTokenError,
    InvalidCredentialsError,
    InvalidCurrentPasswordError,
    InvalidEmailAddressError,
    InvalidEmailChangeTokenError,
    InvalidPasswordResetTokenError,
    InvalidSessionRecoveryTokenError,
    InvitationNotAllowedError,
    InvitationRevocationAccessDeniedError,
    InvitationRevocationNotAllowedError,
    LastAdministratorError,
    PasswordResetNotAllowedError,
    PasswordResetRequiredError,
    PasswordUnchangedError,
    ProfileUpdateNotAllowedError,
    SessionLimitReachedError,
    SessionNotActiveError,
    SessionNotFoundError,
    SessionRecoveryResult,
    UserAlreadyExistsError,
    UserCreationNotAllowedError,
    UserDeletionNotAllowedError,
    UserDetailNotAllowedError,
    UserListingNotAllowedError,
    UserNotFoundError,
    UserRestorationNotAllowedError,
    UserSuspensionNotAllowedError,
    activate_user,
    authenticate_access_token,
    cancel_email_change,
    change_user_email_as_administrator,
    change_user_password,
    complete_session_recovery,
    correct_pending_user_email,
    create_user,
    delete_user,
    get_user_detail,
    issue_administrator_password_reset,
    list_administrator_user_sessions,
    list_session_recovery_sessions,
    list_user_session_history,
    list_users,
    login_user,
    logout_session,
    refresh_session,
    require_user_password_reset,
    reset_user_password,
    restore_user,
    revoke_administrator_user_session,
    revoke_administrator_user_sessions,
    revoke_all_user_sessions,
    revoke_other_sessions,
    revoke_user_invitations,
    revoke_user_session,
    suspend_user,
    update_own_profile,
    update_user_profile_as_administrator,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

DbSession = Annotated[Session, Depends(get_db_session)]

logout_bearer_scheme = HTTPBearer(auto_error=False)

LogoutCredentials = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(logout_bearer_scheme),
]

recovery_bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="SessionRecoveryBearer",
    description="Restricted session-recovery credential.",
)

SessionRecoveryCredentials = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(recovery_bearer_scheme),
]


def unauthorized_session_recovery_response() -> JSONResponse:
    """Return a generic response for invalid recovery credentials."""
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "code": "INVALID_RECOVERY_TOKEN",
                "message": "Invalid session recovery credential.",
            }
        },
        headers={
            "Cache-Control": "no-store",
            "WWW-Authenticate": "Bearer",
        },
    )


@router.post(
    "/activate",
    response_model=ActivateUserResponse,
    status_code=200,
)
def activate_account(
    payload: ActivateUserRequest,
    session: DbSession,
    response: Response,
) -> ActivateUserResponse | JSONResponse:
    """Activate a pending account using a one-time credential."""
    try:
        activate_user(
            session,
            token=payload.token,
            password=payload.password,
        )
    except InvalidActivationTokenError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_ACTIVATION_TOKEN",
                    "message": "Invalid or expired activation credential.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except ValueError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "PASSWORD_POLICY_VIOLATION",
                    "message": "Password does not meet the required policy.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return ActivateUserResponse(message="Account activated successfully.")


@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse,
    status_code=202,
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    response: Response,
    background_tasks: BackgroundTasks,
) -> ForgotPasswordResponse | JSONResponse:
    """Accept a public password-recovery request."""
    settings = cast(Settings, request.app.state.settings)

    if (
        settings.smtp_host is None
        or settings.smtp_from_email is None
        or settings.public_url is None
    ):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "PASSWORD_RECOVERY_UNAVAILABLE",
                    "message": (
                        "Email-based password recovery is unavailable. "
                        "Contact your administrator."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        source_ip = resolve_client_ip(request)

    except ClientIPResolutionError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "CLIENT_IP_UNAVAILABLE",
                    "message": "Unable to determine client IP address.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    session_factory = cast(
        sessionmaker[Session],
        request.app.state.session_factory,
    )

    background_tasks.add_task(
        process_password_recovery_task,
        session_factory,
        settings=settings,
        email=payload.email,
        source_ip=source_ip,
    )

    response.headers["Cache-Control"] = "no-store"

    return ForgotPasswordResponse(
        message=(
            "If the account is eligible, password reset instructions will be sent."
        ),
    )


@router.post(
    "/reset-password",
    response_model=ResetPasswordResponse,
    status_code=200,
)
def complete_password_reset(
    payload: ResetPasswordRequest,
    session: DbSession,
    response: Response,
) -> ResetPasswordResponse | JSONResponse:
    """Complete password recovery using a one-time credential."""
    try:
        reset_user_password(
            session,
            token=payload.token,
            new_password=payload.new_password,
        )
    except InvalidPasswordResetTokenError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_RESET_TOKEN",
                    "message": "Invalid or expired password-reset credential.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except ValueError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "PASSWORD_POLICY_VIOLATION",
                    "message": "Password does not meet the required policy.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return ResetPasswordResponse(message="Password reset successfully.")


@router.post(
    "/verify-email-change",
    status_code=200,
)
def verify_email_change_endpoint(
    payload: VerifyEmailChangeRequest,
    session: DbSession,
    request: Request,
) -> JSONResponse:
    """Confirm a new login email using a one-time credential."""
    settings = cast(Settings, request.app.state.settings)

    try:
        confirm_email_change(
            session,
            settings=settings,
            token=payload.token,
        )
    except InvalidEmailChangeTokenError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_EMAIL_CHANGE_TOKEN",
                    "message": "Invalid or expired email-change credential.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailAlreadyExistsError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_ALREADY_EXISTS",
                    "message": "A user with this email address already exists.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return JSONResponse(
        status_code=200,
        content={"message": "Email address verified successfully."},
        headers={"Cache-Control": "no-store"},
    )


users_router = APIRouter(
    prefix="/api/v1/users",
    tags=["Users"],
)


@users_router.get(
    "/me",
    response_model=UserDetailResponse,
    status_code=200,
)
def get_my_profile(
    current_user: CurrentUser,
) -> UserDetailResponse:
    """Return the authenticated user's profile."""
    return UserDetailResponse(
        data=UserDetail.model_validate(current_user),
    )


@users_router.patch(
    "/me",
    response_model=UserDetailResponse,
    status_code=200,
)
def update_my_profile(
    payload: UpdateUserProfileRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    response: Response,
) -> UserDetailResponse | JSONResponse:
    """Update the authenticated user's editable profile fields."""
    if credentials is None:
        return unauthorized_logout_response()

    changes = payload.model_dump(exclude_unset=True)

    try:
        user = update_own_profile(
            session,
            access_token=credentials.credentials,
            changes=changes,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except ProfileUpdateNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "PROFILE_UPDATE_NOT_ALLOWED",
                    "message": "Account is not eligible for profile updates.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return UserDetailResponse(
        data=UserDetail.model_validate(user),
    )


@users_router.post(
    "/me/change-password",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def change_password(
    payload: ChangePasswordRequest,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response:
    """Change the authenticated user's password."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        change_user_password(
            session,
            access_token=credentials.credentials,
            current_password=payload.current_password,
            new_password=payload.new_password,
        )

    except InvalidCredentialsError:
        return unauthorized_logout_response()

    except InvalidCurrentPasswordError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_CURRENT_PASSWORD",
                    "message": "The current password is incorrect.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except PasswordUnchangedError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "PASSWORD_UNCHANGED",
                    "message": (
                        "The new password must differ from the current password."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except ValueError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "PASSWORD_POLICY_VIOLATION",
                    "message": "Password does not meet the required policy.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.post(
    "/me/email-change",
    status_code=200,
)
def request_email_change(
    payload: RequestEmailChangeRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
) -> JSONResponse:
    """Request verification of a new login email address."""
    if credentials is None:
        return unauthorized_logout_response()

    settings = cast(Settings, request.app.state.settings)

    try:
        email_change_required = request_email_change_verification(
            session,
            settings=settings,
            access_token=credentials.credentials,
            current_password=payload.current_password,
            email=payload.email,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except InvalidCurrentPasswordError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_CURRENT_PASSWORD",
                    "message": "The current password is incorrect.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except InvalidEmailAddressError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "INVALID_EMAIL",
                    "message": "Invalid email address.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailAlreadyExistsError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_ALREADY_EXISTS",
                    "message": "A user with this email address already exists.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except (EmailChangeDeliveryError, EmailChangeURLNotConfiguredError):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "EMAIL_DELIVERY_UNAVAILABLE",
                    "message": "Email verification delivery is unavailable.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailChangeRateLimitedError:
        return JSONResponse(
            status_code=429,
            content={
                "error": {
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": "Please wait before requesting another email change.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    if not email_change_required:
        return JSONResponse(
            status_code=200,
            content={"message": "Email address is unchanged."},
            headers={"Cache-Control": "no-store"},
        )

    return JSONResponse(
        status_code=200,
        content={
            "message": "Email-change verification has been sent.",
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=200,
)
def login(
    payload: LoginRequest,
    session: DbSession,
    request: Request,
    response: Response,
) -> LoginResponse | JSONResponse:
    """Authenticate a user and issue login or recovery credentials."""
    settings = cast(Settings, request.app.state.settings)

    try:
        result = login_user(
            session,
            email=payload.email,
            password=payload.password,
            access_token_expiry_minutes=(settings.access_token_expiry_minutes),
            refresh_session_expiry_days=(settings.refresh_session_expiry_days),
            max_active_sessions=settings.max_active_sessions,
            session_recovery_expiry_minutes=(settings.session_recovery_expiry_minutes),
        )

    except InvalidCredentialsError:
        return JSONResponse(
            status_code=401,
            content={
                "error": {
                    "code": "INVALID_CREDENTIALS",
                    "message": "Invalid email address or password.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except PasswordResetRequiredError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "PASSWORD_RESET_REQUIRED",
                    "message": "Password reset is required before login.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    if isinstance(result, SessionRecoveryResult):
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "SESSION_LIMIT_REACHED",
                    "message": "Maximum active sessions reached.",
                },
                "recovery": {
                    "token": result.token,
                    "expires_in": result.expires_in,
                },
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return LoginResponse(
        data=LoginTokenData(
            access_token=result.access_token,
            refresh_token=result.refresh_token,
            token_type="Bearer",
            expires_in=settings.access_token_expiry_minutes * 60,
            refresh_expires_at=result.session_expires_at,
            session_id=result.session_id,
        )
    )


@router.get(
    "/session-recovery/sessions",
    response_model=SessionRecoverySessionsResponse,
    status_code=200,
)
def get_session_recovery_sessions(
    credentials: SessionRecoveryCredentials,
    session: DbSession,
    response: Response,
) -> SessionRecoverySessionsResponse | JSONResponse:
    """List active sessions using a restricted recovery credential."""
    if credentials is None:
        return unauthorized_session_recovery_response()

    try:
        results = list_session_recovery_sessions(
            session,
            recovery_token=credentials.credentials,
        )
    except InvalidSessionRecoveryTokenError:
        return unauthorized_session_recovery_response()

    response.headers["Cache-Control"] = "no-store"

    return SessionRecoverySessionsResponse(
        data=[
            SessionRecoverySessionDetail(
                session_id=item.session_id,
                created_at=item.created_at,
                expires_at=item.expires_at,
                last_used_at=item.last_used_at,
                login_ip=item.login_ip,
                last_seen_ip=item.last_seen_ip,
                machine_name=item.machine_name,
                is_current=item.is_current,
            )
            for item in results
        ],
    )


@router.post(
    "/session-recovery/complete",
    response_model=LoginResponse,
    status_code=200,
)
def complete_recovery(
    payload: CompleteSessionRecoveryRequest,
    credentials: SessionRecoveryCredentials,
    session: DbSession,
    request: Request,
    response: Response,
) -> LoginResponse | JSONResponse:
    """Replace an active session using a restricted recovery credential."""
    if credentials is None:
        return unauthorized_session_recovery_response()

    settings = cast(Settings, request.app.state.settings)

    try:
        result = complete_session_recovery(
            session,
            recovery_token=credentials.credentials,
            target_session_id=payload.revoke_session_id,
            access_token_expiry_minutes=(settings.access_token_expiry_minutes),
            refresh_session_expiry_days=(settings.refresh_session_expiry_days),
            max_active_sessions=settings.max_active_sessions,
        )

    except InvalidSessionRecoveryTokenError:
        return unauthorized_session_recovery_response()

    except SessionNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except SessionNotActiveError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "SESSION_NOT_ACTIVE",
                    "message": "Selected session is no longer active.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except SessionLimitReachedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "SESSION_LIMIT_REACHED",
                    "message": "Maximum active sessions reached.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    expires_in = int(
        (result.access_token_expires_at - datetime.now(UTC)).total_seconds()
    )

    response.headers["Cache-Control"] = "no-store"

    return LoginResponse(
        data=LoginTokenData(
            access_token=result.access_token,
            refresh_token=result.refresh_token,
            token_type="Bearer",
            expires_in=max(0, expires_in),
            refresh_expires_at=result.session_expires_at,
            session_id=result.session_id,
        )
    )


@router.post(
    "/refresh",
    response_model=LoginResponse,
    status_code=200,
)
def refresh_login(
    payload: RefreshTokenRequest,
    session: DbSession,
    request: Request,
    response: Response,
) -> LoginResponse | JSONResponse:
    """Rotate refresh credentials for an existing session."""
    settings = cast(Settings, request.app.state.settings)

    try:
        result = refresh_session(
            session,
            refresh_token=payload.refresh_token,
            access_token_expiry_minutes=(settings.access_token_expiry_minutes),
        )
    except InvalidCredentialsError:
        return JSONResponse(
            status_code=401,
            content={
                "error": {
                    "code": "INVALID_REFRESH_TOKEN",
                    "message": "Invalid or expired refresh credential.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    expires_in = int(
        (result.access_token_expires_at - datetime.now(UTC)).total_seconds()
    )

    response.headers["Cache-Control"] = "no-store"

    return LoginResponse(
        data=LoginTokenData(
            access_token=result.access_token,
            refresh_token=result.refresh_token,
            token_type="Bearer",
            expires_in=max(0, expires_in),
            refresh_expires_at=result.session_expires_at,
            session_id=result.session_id,
        )
    )


def unauthorized_logout_response() -> JSONResponse:
    """Return the established authentication error envelope."""
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "code": "UNAUTHORIZED",
                "message": "Authentication is required.",
            }
        },
        headers={
            "WWW-Authenticate": "Bearer",
            "Cache-Control": "no-store",
        },
    )


@router.post(
    "/logout",
    status_code=204,
)
def logout(
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response:
    """Revoke the current login session."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        logout_session(
            session,
            access_token=credentials.credentials,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.get(
    "/me/sessions",
    response_model=UserSessionsResponse,
    status_code=200,
)
def get_my_sessions(
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Annotated[
        Literal["active", "revoked", "expired"] | None,
        Query(),
    ] = None,
) -> UserSessionsResponse | JSONResponse:
    """List current and historical sessions for the caller."""
    if credentials is None:
        return unauthorized_logout_response()

    settings = cast(Settings, request.app.state.settings)

    try:
        result = list_user_session_history(
            session,
            access_token=credentials.credentials,
            status=status,
            limit=limit,
            offset=offset,
            retention_days=settings.session_history_retention_days,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    response.headers["Cache-Control"] = "no-store"

    return UserSessionsResponse(
        data=[
            UserSessionDetail(
                session_id=item.session_id,
                created_at=item.created_at,
                expires_at=item.expires_at,
                last_used_at=item.last_used_at,
                revoked_at=item.revoked_at,
                login_ip=item.login_ip,
                last_seen_ip=item.last_seen_ip,
                machine_name=item.machine_name,
                status=item.status,
                is_current=item.is_current,
            )
            for item in result.items
        ],
        pagination=PaginationDetail(
            limit=limit,
            offset=offset,
            total=result.total,
        ),
    )


@users_router.delete(
    "/me/sessions/{session_id}",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def delete_my_session(
    session_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
    response: Response,
) -> Response | JSONResponse:
    """Revoke an owned session without deleting its history."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoke_user_session(
            session,
            access_token=credentials.credentials,
            target_session_id=session_id,
        )
    except SessionNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    response.headers["Cache-Control"] = "no-store"
    response.status_code = 204
    return response


@users_router.post(
    "/me/sessions/revoke-others",
    response_model=RevokeOtherSessionsResponse,
    status_code=200,
)
def revoke_my_other_sessions(
    credentials: LogoutCredentials,
    session: DbSession,
    response: Response,
) -> RevokeOtherSessionsResponse | JSONResponse:
    """Revoke all other active sessions while preserving the caller."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoked_count = revoke_other_sessions(
            session,
            access_token=credentials.credentials,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    response.headers["Cache-Control"] = "no-store"

    return RevokeOtherSessionsResponse(
        data=RevokeOtherSessionsData(
            revoked_count=revoked_count,
        )
    )


@users_router.delete(
    "/me/sessions",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def revoke_my_all_sessions(
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Revoke every session owned by the authenticated user."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoke_all_user_sessions(
            session,
            access_token=credentials.credentials,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.get(
    "",
    response_model=UsersResponse,
    status_code=200,
)
def get_users(
    current_user: CurrentUser,
    session: DbSession,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Annotated[
        Literal["pending", "active", "suspended"] | None,
        Query(),
    ] = None,
    system_role: Annotated[
        Literal["administrator", "user"] | None,
        Query(),
    ] = None,
    search: str | None = None,
    sort_by: Literal["created_at", "email", "display_name", "status"] = "created_at",
    sort_order: Literal["asc", "desc"] = "desc",
) -> UsersResponse | JSONResponse:
    """List user accounts for a system administrator."""
    try:
        users, total = list_users(
            session,
            actor=current_user,
            limit=limit,
            offset=offset,
            status=status,
            system_role=system_role,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except UserListingNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
        )

    response.headers["Cache-Control"] = "no-store"

    return UsersResponse(
        data=[UserSummary.model_validate(user) for user in users],
        pagination=PaginationDetail(
            limit=limit,
            offset=offset,
            total=total,
        ),
    )


@users_router.get(
    "/{user_id}",
    response_model=UserDetailResponse,
    status_code=200,
)
def get_user_by_id(
    user_id: UUID,
    current_user: CurrentUser,
    session: DbSession,
    response: Response,
) -> UserDetailResponse | JSONResponse:
    """Retrieve user account details as an administrator."""
    try:
        user = get_user_detail(
            session,
            actor=current_user,
            user_id=user_id,
        )
    except UserDetailNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return UserDetailResponse(
        data=UserDetail.model_validate(user),
    )


@users_router.patch(
    "/{user_id}",
    response_model=UserDetailResponse,
    status_code=200,
)
def update_user_profile_as_administrator_route(
    user_id: UUID,
    payload: UpdateUserProfileRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    response: Response,
) -> UserDetailResponse | JSONResponse:
    """Update a user's editable profile fields as an administrator."""
    if credentials is None:
        return unauthorized_logout_response()

    changes = payload.model_dump(exclude_unset=True)

    try:
        user = update_user_profile_as_administrator(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
            changes=changes,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorProfileUpdateNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return UserDetailResponse(
        data=UserDetail.model_validate(user),
    )


@users_router.patch(
    "/{user_id}/email",
    response_model=UserDetailResponse,
    status_code=200,
)
def change_user_email_as_administrator_route(
    user_id: UUID,
    payload: AdminChangeUserEmailRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    response: Response,
) -> UserDetailResponse | JSONResponse:
    """Change a user's login email as an administrator."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        user = change_user_email_as_administrator(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
            email=payload.email,
            current_password=payload.current_password,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except InvalidCurrentPasswordError:
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "INVALID_CURRENT_PASSWORD",
                    "message": "The current password is incorrect.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except AdministratorEmailChangeNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailAlreadyExistsError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_ALREADY_EXISTS",
                    "message": "A user with this email address already exists.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailChangeNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_CHANGE_NOT_ALLOWED",
                    "message": (
                        "Pending accounts must use the invitation-correction workflow."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except ValueError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "INVALID_EMAIL",
                    "message": "Invalid email address.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return UserDetailResponse(
        data=UserDetail.model_validate(user),
    )


@users_router.post(
    "",
    response_model=CreateUserResponse,
    status_code=201,
)
def create_user_account(
    payload: CreateUserRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
) -> CreateUserResponse | JSONResponse:
    """Create a pending user and issue an activation invitation."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        with session.begin():
            actor = authenticate_access_token(
                session,
                access_token=credentials.credentials,
            )
            actor_id = actor.id
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    if (
        actor.system_role != "administrator"
        or actor.status != "active"
        or actor.password_reset_required
    ):
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    settings = cast(Settings, request.app.state.settings)

    if settings.public_url is None:
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_UNAVAILABLE",
                    "message": "Account invitations are not configured.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    delivery = payload.invitation_delivery

    if delivery is None:
        delivery = "email" if settings.smtp_host is not None else "manual"

    if delivery == "email" and (
        settings.smtp_host is None or settings.smtp_from_email is None
    ):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_UNAVAILABLE",
                    "message": "SMTP invitation delivery is not configured.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        user = create_user(
            session,
            actor_id=actor_id,
            email=payload.email,
            display_name=payload.display_name,
            job_title=payload.job_title,
        )
    except UserCreationNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserAlreadyExistsError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_ALREADY_EXISTS",
                    "message": "A user with this email already exists.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except ValueError:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Invalid user account data.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    # Account creation has committed. Invitation delivery
    # is handled separately, including SMTP communication.
    try:
        if delivery == "manual":
            activation_url, expires_at = prepare_activation_invitation(
                session,
                settings=settings,
                actor_id=actor_id,
                user_id=user.id,
            )

            invitation = UserInvitationDetail(
                delivery="manual",
                expires_at=expires_at,
                activation_url=activation_url,
            )
        else:
            expires_at = deliver_activation_invitation(
                session,
                settings=settings,
                actor_id=actor_id,
                user_id=user.id,
            )

            invitation = UserInvitationDetail(
                delivery="email",
                expires_at=expires_at,
            )
    except (ActivationURLNotConfiguredError, InvitationDeliveryError):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_DELIVERY_FAILED",
                    "message": (
                        "Account created, but invitation delivery failed. "
                        "The invitation must be reissued."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return CreateUserResponse(
        data=UserDetail.model_validate(user),
        invitation=invitation,
    )


@users_router.post(
    "/{user_id}/invitations",
    response_model=ReissueInvitationResponse,
    status_code=200,
)
def reissue_user_invitation(
    user_id: UUID,
    payload: ReissueInvitationRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
) -> ReissueInvitationResponse | JSONResponse:
    """Reissue an activation invitation for a pending account."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        with session.begin():
            actor = authenticate_access_token(
                session,
                access_token=credentials.credentials,
            )

            actor_id = actor.id
            is_administrator = (
                actor.system_role == "administrator"
                and actor.status == "active"
                and not actor.password_reset_required
            )

            if is_administrator:
                try:
                    target = get_user_detail(
                        session,
                        actor=actor,
                        user_id=user_id,
                    )
                    target_status = target.status
                except UserNotFoundError:
                    target_status = None
            else:
                target_status = None

    except InvalidCredentialsError:
        return unauthorized_logout_response()

    if not is_administrator:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    if target_status is None:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    if target_status != "pending":
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "INVITATION_NOT_ALLOWED",
                    "message": "Account is not eligible for an invitation.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    settings = cast(Settings, request.app.state.settings)

    delivery = payload.invitation_delivery

    if delivery is None:
        delivery = "email" if settings.smtp_host is not None else "manual"

    if settings.public_url is None or (
        delivery == "email"
        and (settings.smtp_host is None or settings.smtp_from_email is None)
    ):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_UNAVAILABLE",
                    "message": "Requested invitation delivery is not configured.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        if delivery == "manual":
            activation_url, expires_at = prepare_activation_invitation(
                session,
                settings=settings,
                actor_id=actor_id,
                user_id=user_id,
                is_reissue=True,
            )

            invitation = UserInvitationDetail(
                delivery="manual",
                expires_at=expires_at,
                activation_url=activation_url,
            )
        else:
            expires_at = deliver_activation_invitation(
                session,
                settings=settings,
                actor_id=actor_id,
                user_id=user_id,
                is_reissue=True,
            )

            invitation = UserInvitationDetail(
                delivery="email",
                expires_at=expires_at,
            )

    except InvitationNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "INVITATION_NOT_ALLOWED",
                    "message": "Account is no longer eligible for an invitation.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except (ActivationURLNotConfiguredError, InvitationDeliveryError):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_DELIVERY_FAILED",
                    "message": "Invitation could not be delivered. Reissue may be required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return ReissueInvitationResponse(invitation=invitation)


@users_router.post(
    "/{user_id}/invitations/correct-email",
    response_model=ReissueInvitationResponse,
    status_code=200,
)
def correct_pending_email(
    user_id: UUID,
    payload: CorrectPendingEmailRequest,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
) -> ReissueInvitationResponse | JSONResponse:
    """Correct a pending account's email and replace its invitation."""

    if credentials is None:
        return unauthorized_logout_response()

    try:
        with session.begin():
            actor = authenticate_access_token(
                session,
                access_token=credentials.credentials,
            )

            is_administrator = (
                actor.system_role == "administrator"
                and actor.status == "active"
                and not actor.password_reset_required
            )

    except InvalidCredentialsError:
        return unauthorized_logout_response()

    if not is_administrator:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    settings = cast(Settings, request.app.state.settings)

    delivery = payload.invitation_delivery

    if delivery is None:
        delivery = "email" if settings.smtp_host is not None else "manual"

    if settings.public_url is None or (
        delivery == "email"
        and (settings.smtp_host is None or settings.smtp_from_email is None)
    ):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_UNAVAILABLE",
                    "message": ("Requested invitation delivery is not available."),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        if delivery == "manual":
            raw_token, expires_at = correct_pending_user_email(
                session,
                access_token=credentials.credentials,
                user_id=user_id,
                email=payload.email,
                expiry_hours=settings.invitation_expiry_hours,
            )

            invitation = UserInvitationDetail(
                delivery="manual",
                expires_at=expires_at,
                activation_url=build_activation_url(
                    settings,
                    token=raw_token,
                ),
            )
        else:
            expires_at = deliver_corrected_activation_invitation(
                session,
                settings=settings,
                access_token=credentials.credentials,
                user_id=user_id,
                email=payload.email,
            )

            invitation = UserInvitationDetail(
                delivery="email",
                expires_at=expires_at,
            )

    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorEmailChangeNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except InvitationNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "INVITATION_NOT_ALLOWED",
                    "message": ("Account is not eligible for email correction."),
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailAlreadyExistsError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_ALREADY_EXISTS",
                    "message": ("A user with this email address already exists."),
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except EmailUnchangedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "EMAIL_UNCHANGED",
                    "message": "The requested email address is unchanged.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except (ActivationURLNotConfiguredError, InvitationDeliveryError):
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "INVITATION_DELIVERY_FAILED",
                    "message": "Invitation could not be delivered.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "INVALID_EMAIL",
                    "message": str(exc),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return ReissueInvitationResponse(invitation=invitation)


@users_router.delete(
    "/{user_id}/invitations",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def revoke_user_invitations_as_administrator(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Revoke outstanding activation invitations for a pending user."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoke_user_invitations(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except InvitationRevocationAccessDeniedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except InvitationRevocationNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "INVITATION_REVOCATION_NOT_ALLOWED",
                    "message": "Account is not eligible for invitation revocation.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.post(
    "/{user_id}/password-reset",
    response_model=AdministratorPasswordResetResponse,
    status_code=200,
)
def reset_user_password_as_administrator(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
) -> AdministratorPasswordResetResponse | JSONResponse:
    """Issue a password-reset link for manual delivery."""
    if credentials is None:
        return unauthorized_logout_response()

    settings = cast(Settings, request.app.state.settings)

    try:
        reset_url, expires_at = issue_administrator_password_reset(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
            settings=settings,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorPasswordResetNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except PasswordResetNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "PASSWORD_RESET_NOT_ALLOWED",
                    "message": "Account is not eligible for password recovery.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except PasswordResetURLNotConfiguredError:
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "PASSWORD_RESET_UNAVAILABLE",
                    "message": "Password recovery is not configured.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return AdministratorPasswordResetResponse(
        data=AdministratorPasswordResetData(
            delivery="manual",
            reset_url=reset_url,
            expires_at=expires_at,
        )
    )


@users_router.post(
    "/{user_id}/require-password-reset",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def require_user_password_reset_as_administrator(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response:
    """Require password recovery and revoke existing credentials."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        require_user_password_reset(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorPasswordResetNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except PasswordResetNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "PASSWORD_RESET_NOT_ALLOWED",
                    "message": "Account is not eligible for password recovery.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except LastAdministratorError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "LAST_ADMINISTRATOR",
                    "message": (
                        "The last authentication-eligible administrator "
                        "cannot be required to reset their password."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.delete(
    "/{user_id}",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def delete_user_account(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response:
    """Permanently delete a user account."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        delete_user(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
        )

    except InvalidCredentialsError:
        return unauthorized_logout_response()

    except UserDeletionNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    except LastAdministratorError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "LAST_ADMINISTRATOR",
                    "message": (
                        "The last authentication-eligible administrator cannot be deleted."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.post(
    "/{user_id}/suspend",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def suspend_user_account(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Suspend an active account and revoke its sessions."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        with session.begin():
            actor = authenticate_access_token(
                session,
                access_token=credentials.credentials,
            )

            actor_id = actor.id
            is_administrator = (
                actor.system_role == "administrator"
                and actor.status == "active"
                and not actor.password_reset_required
            )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    if not is_administrator:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        suspend_user(
            session,
            actor_id=actor_id,
            user_id=user_id,
        )
    except LastAdministratorError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "LAST_ADMINISTRATOR",
                    "message": (
                        "The last authentication-eligible administrator cannot be suspended."
                    ),
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserSuspensionNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "SUSPENSION_NOT_ALLOWED",
                    "message": "Account is not eligible for suspension.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.post(
    "/{user_id}/restore",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def restore_user_account(
    user_id: UUID,
    payload: RestoreUserRequest,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Restore a suspended account without reviving old sessions."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        with session.begin():
            actor = authenticate_access_token(
                session,
                access_token=credentials.credentials,
            )

            actor_id = actor.id
            is_administrator = (
                actor.system_role == "administrator"
                and actor.status == "active"
                and not actor.password_reset_required
            )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    if not is_administrator:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    try:
        restore_user(
            session,
            actor_id=actor_id,
            user_id=user_id,
            require_password_reset=payload.require_password_reset,
        )
    except UserRestorationNotAllowedError:
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "RESTORATION_NOT_ALLOWED",
                    "message": "Account is not eligible for restoration.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.get(
    "/{user_id}/sessions",
    response_model=UserSessionsResponse,
    status_code=200,
)
def get_user_sessions_as_administrator(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Annotated[
        Literal["active", "revoked", "expired"] | None,
        Query(),
    ] = None,
) -> UserSessionsResponse | JSONResponse:
    """List a user's session history as a system administrator."""
    if credentials is None:
        return unauthorized_logout_response()

    settings = cast(Settings, request.app.state.settings)

    try:
        result = list_administrator_user_sessions(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
            status=status,
            limit=limit,
            offset=offset,
            retention_days=settings.session_history_retention_days,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorSessionAccessNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"

    return UserSessionsResponse(
        data=[
            UserSessionDetail(
                session_id=item.session_id,
                created_at=item.created_at,
                expires_at=item.expires_at,
                last_used_at=item.last_used_at,
                revoked_at=item.revoked_at,
                login_ip=item.login_ip,
                last_seen_ip=item.last_seen_ip,
                machine_name=item.machine_name,
                status=item.status,
                is_current=item.is_current,
            )
            for item in result.items
        ],
        pagination=PaginationDetail(
            limit=limit,
            offset=offset,
            total=result.total,
        ),
    )


@users_router.delete(
    "/{user_id}/sessions/{session_id}",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def revoke_user_session_as_administrator(
    user_id: UUID,
    session_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Revoke one user's session as a system administrator."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoke_administrator_user_session(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
            target_session_id=session_id,
        )
    except SessionNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorSessionAccessNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.delete(
    "/{user_id}/sessions",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def revoke_all_user_sessions_as_administrator(
    user_id: UUID,
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response | JSONResponse:
    """Revoke all active sessions for a user as an administrator."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        revoke_administrator_user_sessions(
            session,
            access_token=credentials.credentials,
            user_id=user_id,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()
    except AdministratorSessionAccessNotAllowedError:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Administrator privileges are required.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )
    except UserNotFoundError:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "USER_NOT_FOUND",
                    "message": "User account not found.",
                }
            },
            headers={"Cache-Control": "no-store"},
        )

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )


@users_router.delete(
    "/me/email-change",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def cancel_my_email_change(
    credentials: LogoutCredentials,
    session: DbSession,
) -> Response:
    """Cancel outstanding email-change verification requests."""
    if credentials is None:
        return unauthorized_logout_response()

    try:
        cancel_email_change(
            session,
            access_token=credentials.credentials,
        )
    except InvalidCredentialsError:
        return unauthorized_logout_response()

    return Response(
        status_code=204,
        headers={"Cache-Control": "no-store"},
    )
