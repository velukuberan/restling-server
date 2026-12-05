"""Shared PostgreSQL connection and session infrastructure."""

from sqlalchemy import URL, Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from restling_server.core.config import Settings


class Base(DeclarativeBase):
    """Base class for application database models."""


def create_database_engine(settings: Settings) -> Engine:
    """Create a PostgreSQL engine using validated configuration."""
    database_url = URL.create(
        drivername="postgresql+psycopg",
        username=settings.postgres_user,
        password=settings.postgres_password.get_secret_value(),
        host=settings.postgres_host,
        port=settings.postgres_port,
        database=settings.postgres_db,
    )

    return create_engine(
        database_url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": settings.database_connect_timeout_seconds},
        pool_timeout=settings.database_pool_timeout_seconds,
    )


def is_database_ready(engine: Engine, *, timeout_seconds: int) -> bool:
    """Probe PostgreSQL without retaining a connection or changing session settings."""
    try:
        with engine.connect() as connection:
            # The implicit transaction rolls back on connection close. The local
            # setting therefore cannot leak into the next pool checkout.
            connection.execute(
                text("SELECT set_config('statement_timeout', :timeout, true)"),
                {"timeout": f"{timeout_seconds}s"},
            )
            return connection.scalar(text("SELECT 1")) == 1
    except SQLAlchemyError:
        # Readiness is an availability signal, not a database diagnostic dump.
        return False


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a factory for independent synchronous DB sessions."""
    return sessionmaker(bind=engine, expire_on_commit=False)
