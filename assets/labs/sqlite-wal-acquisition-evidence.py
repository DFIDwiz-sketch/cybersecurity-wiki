#!/usr/bin/env python3
"""Compare SQLite acquisition views using fresh, fictional databases only."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory


def inspect(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as database:
        integrity = database.execute("PRAGMA integrity_check").fetchall()
        labels = database.execute("SELECT label FROM observations ORDER BY id").fetchall()
        return integrity, [label for label, in labels]


def check(name, actual, expected):
    if actual != expected:
        raise SystemExit(f"FAIL {name}: {actual!r}, expected {expected!r}")
    print(f"PASS {name}: {actual!r}")


def main():
    print(f"SQLite {sqlite3.sqlite_version}")
    with TemporaryDirectory(prefix="sqlite-wal-lab-") as directory:
        root = Path(directory)
        source = root / "source.db"
        wal = root / "source.db-wal"
        main_only = root / "main-only.db"
        pair = root / "paired.db"
        logical = root / "logical.db"

        with closing(sqlite3.connect(source)) as writer:
            writer.execute("CREATE TABLE observations(id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
            writer.execute("INSERT INTO observations VALUES (1, 'baseline')")
            writer.commit()
            check("journal mode", writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            before = sha256(source.read_bytes()).hexdigest()
            writer.executemany("INSERT INTO observations VALUES (?, ?)",
                               [(2, "committed A"), (3, "committed B")])
            writer.commit()

            # Only our idle writer exists at copy time. This is not a live acquisition recipe.
            shutil.copyfile(source, main_only)
            shutil.copyfile(source, pair)
            shutil.copyfile(wal, root / "paired.db-wal")
            check("main hash unchanged after WAL commit", sha256(main_only.read_bytes()).hexdigest() == before, True)
            check("main-only", inspect(main_only), ([("ok",)], ["baseline"]))
            check("paired view", inspect(pair), ([("ok",)], ["baseline", "committed A", "committed B"]))

            writer.execute("INSERT INTO observations VALUES (4, 'uncommitted')")
            try:
                with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as reader:
                    with closing(sqlite3.connect(logical)) as destination:
                        reader.backup(destination)
            finally:
                writer.rollback()
            check("logical backup excludes open transaction", inspect(logical),
                  ([("ok",)], ["baseline", "committed A", "committed B"]))

            checkpoint = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            check("checkpoint busy flag", checkpoint[0], 0)
            check("checkpointed main has changed", sha256(source.read_bytes()).hexdigest() != before, True)
            check("controlled WAL truncated", wal.stat().st_size, 0)


if __name__ == "__main__":
    main()
