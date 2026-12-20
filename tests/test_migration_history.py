"""Prevent two features from silently using the same migration number."""

from pathlib import Path
from runpy import run_path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from tests.test_migration_0009 import _alembic, _inspect, _ok, _rows, migration_url  # noqa: F401


def test_migration_ids_are_unique():
    versions = Path(__file__).resolve().parents[1] / "alembic" / "versions"
    seen = {}
    for path in sorted(versions.glob("*.py")):
        if path.name.startswith("_"):
            continue
        revision = run_path(str(path))["revision"]
        assert revision not in seen, f"Revision {revision} occurs in both {seen[revision]} and {path.name}"
        seen[revision] = path.name


async def test_incompatible_0016_stops_before_applying_any_changes(migration_url):  # noqa: F811
    _ok(migration_url, "upgrade", "0015")
    engine = create_async_engine(migration_url)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("ALTER TABLE user_sessions ADD COLUMN auth_source VARCHAR(16) DEFAULT 'local'"))
            await conn.execute(text("UPDATE alembic_version SET version_num = '0016'"))
        result = _alembic(migration_url, "upgrade", "head")
        assert result.returncode != 0 and "Incompatible revision 0016" in result.stderr
        assert [row[0] for row in await _rows(engine, "SELECT version_num FROM alembic_version")] == ["0016"]
        columns = await _inspect(engine, lambda inspector: inspector.get_columns("instances"))
        assert "migration_trial" not in {col["name"] for col in columns}
    finally:
        await engine.dispose()
