"""edited compose files: instances.compose_text and compose_base

A compose instance can keep its own version of the repository's compose file, edited in Slipway, which every
deploy runs in place of the repository's. ``compose_text`` is that version, encrypted like the variables;
``compose_base`` is the SHA-256 of the repository's file it was edited from, to say when that has changed since.
NULL for every instance until then: the repository's file is used.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-29 12:00:00.000000
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0020'
down_revision: str | None = '0019'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('instances', schema=None) as batch_op:
        batch_op.add_column(sa.Column('compose_text', sa.Text(), nullable=True))
        batch_op.add_column(sa.Column('compose_base', sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('instances', schema=None) as batch_op:
        batch_op.drop_column('compose_base')
        batch_op.drop_column('compose_text')
