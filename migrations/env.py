"""Alembic migration environment."""

from alembic import context

from restling_server.core.config import load_settings
from restling_server.core.database import create_database_engine
from restling_server.users.models import User

# ORM metadata will be registered when models are introduced.
target_metadata = User.metadata


def run_migrations_online() -> None:
    """Run migrations using the configured PostgreSQL engine."""
    engine = create_database_engine(load_settings())

    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
            )

            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("Offline migrations are not configured.")
else:
    run_migrations_online()
