"""add session recovery tokens

Revision ID: 644f70ac58ad
Revises: 5ca4739079c9
Create Date: 2026-11-30 20:04:47.374632

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "644f70ac58ad"
down_revision: str | Sequence[str] | None = "5ca4739079c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "session_recovery_tokens",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "LENGTH(TRIM(token_hash)) > 0",
            name="ck_session_recovery_tokens_hash_not_empty",
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR revoked_at IS NULL",
            name="ck_session_recovery_tokens_terminal_state",
        ),
        sa.CheckConstraint(
            "expires_at > created_at", name="ck_session_recovery_tokens_expiry"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "token_hash", name="session_recovery_tokens_token_hash_key"
        ),
    )
    op.create_index(
        "ix_session_recovery_tokens_expires_at",
        "session_recovery_tokens",
        ["expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_session_recovery_tokens_user_id",
        "session_recovery_tokens",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_session_recovery_tokens_user_id", table_name="session_recovery_tokens"
    )
    op.drop_index(
        "ix_session_recovery_tokens_expires_at", table_name="session_recovery_tokens"
    )
    op.drop_table("session_recovery_tokens")
