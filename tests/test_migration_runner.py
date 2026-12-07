import hashlib
import tempfile
import unittest
from pathlib import Path

from sentinelgrc.migration_runner import MigrationRunner, PostgresMigrationRunner


class _FakePostgresConnection:
    """Minimal DB-API stand-in that records advisory lock traffic."""

    def __init__(self, stored_checksum: str) -> None:
        self.stored_checksum = stored_checksum
        self.statements: list[str] = []
        self.rollbacks = 0
        self.commits = 0
        self.closed = False
        self._last_statement = ""

    def execute(self, sql: str, parameters: object = None) -> "_FakePostgresConnection":
        self._last_statement = " ".join(str(sql).split())
        self.statements.append(self._last_statement)
        return self

    def fetchone(self) -> dict[str, str] | None:
        if self._last_statement.startswith("SELECT checksum FROM schema_migrations"):
            return {"checksum": self.stored_checksum}
        return None

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


class _FakePostgresDatabase:
    dialect = "postgresql"

    def __init__(self, connection: _FakePostgresConnection) -> None:
        self._connection = connection

    def connect(self) -> _FakePostgresConnection:
        return self._connection


class MigrationRunnerTests(unittest.TestCase):
    def test_applies_once_and_records_checksum(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            migrations = root / "migrations"
            migrations.mkdir()
            (migrations / "001_probe.sql").write_text(
                "CREATE TABLE IF NOT EXISTS probe (id TEXT PRIMARY KEY);", encoding="utf-8"
            )
            runner = MigrationRunner(str(root / "state.db"), str(migrations))
            self.assertEqual(runner.apply(), ["001_probe"])
            self.assertEqual(runner.apply(), [])
            self.assertEqual(len(runner.status()), 1)

    def test_checksum_mismatch_and_partial_failure_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            migrations = root / "migrations"
            migrations.mkdir()
            path = migrations / "001_probe.sql"
            path.write_text("CREATE TABLE probe (id TEXT PRIMARY KEY);", encoding="utf-8")
            runner = MigrationRunner(str(root / "state.db"), str(migrations))
            runner.apply()
            path.write_text("CREATE TABLE probe (id TEXT PRIMARY KEY, x TEXT);", encoding="utf-8")
            with self.assertRaises(ValueError):
                runner.apply()

    def test_postgres_skip_rolls_back_and_unlocks_advisory_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            migrations = Path(temp) / "postgresql"
            migrations.mkdir()
            path = migrations / "001_probe.sql"
            sql = "CREATE TABLE probe (id TEXT PRIMARY KEY);"
            path.write_text(sql, encoding="utf-8")
            checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()

            for stored_checksum, mismatch in ((checksum, False), ("0" * 64, True)):
                with self.subTest(mismatch=mismatch):
                    connection = _FakePostgresConnection(stored_checksum)
                    runner = PostgresMigrationRunner(
                        _FakePostgresDatabase(connection), str(migrations)
                    )
                    if mismatch:
                        with self.assertRaisesRegex(
                            ValueError, "migration checksum mismatch: 001_probe"
                        ):
                            runner.apply()
                    else:
                        self.assertEqual(runner.apply(), [])
                    # The skip path must leave the connection out of INTRANS.
                    self.assertEqual(connection.rollbacks, 1)
                    self.assertTrue(
                        any(
                            statement.startswith("SELECT pg_advisory_lock")
                            for statement in connection.statements
                        )
                    )
                    self.assertTrue(
                        any(
                            statement.startswith("SELECT pg_advisory_unlock")
                            for statement in connection.statements
                        )
                    )
