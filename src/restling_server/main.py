"""Restling Server FastAPI application."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import Engine

from restling_server.core.config import Settings, load_settings
from restling_server.core.database import (
    create_database_engine,
    create_session_factory,
    is_database_ready,
)
from restling_server.users.dependencies import AccessUnauthorizedError
from restling_server.users.routes import router as auth_router
from restling_server.users.routes import users_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Initialize and release application database infrastructure."""
    settings = load_settings()

    engine = create_database_engine(settings)
    app.state.engine = engine
    app.state.settings = settings
    app.state.session_factory = create_session_factory(engine)

    try:
        yield
    finally:
        engine.dispose()


app = FastAPI(
    title="Restling Server",
    lifespan=lifespan,
)

app.include_router(auth_router)
app.include_router(users_router)


@app.exception_handler(RequestValidationError)
def handle_request_validation_error(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return a consistent response for malformed HTTP requests."""
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "Invalid request data.",
            }
        },
        headers={"Cache-Control": "no-store"},
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "restling-server",
    }


@app.get("/ready", responses={503: {"description": "Database is unavailable."}})
def readiness(request: Request) -> JSONResponse:
    """Report current database connectivity independently of process liveness."""
    engine: Engine = request.app.state.engine
    settings: Settings = request.app.state.settings
    headers = {"Cache-Control": "no-store"}

    if is_database_ready(
        engine, timeout_seconds=settings.database_readiness_timeout_seconds
    ):
        return JSONResponse(
            status_code=200,
            content={"status": "ready", "service": "restling-server"},
            headers=headers,
        )

    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "code": "DATABASE_UNAVAILABLE",
                "message": "Database is unavailable.",
            }
        },
        headers=headers,
    )


@app.exception_handler(AccessUnauthorizedError)
def handle_access_unauthorized(
    request: Request,
    exc: AccessUnauthorizedError,
) -> Response:
    """Return the standard authentication failure response."""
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
