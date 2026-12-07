"""migration trials: instances.migration_trial

A trial run of a migration is a deployment of kind 'migrate' with options["migration"]["trial"] set. What it
put on the new host (kept running there, or left after a failure Slipway could not clean up) is recorded on
the instance until it is removed, so it is never forgotten and the real migration can't run into it.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-07 12:00:00.000000
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0017'
down_revision: str | None = '0016'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')


def upgrade() -> None:
    with op.batch_alter_table('instances', schema=None) as batch_op:
        batch_op.add_column(sa.Column('migration_trial', JSON, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('instances', schema=None) as batch_op:
        batch_op.drop_column('migration_trial')
