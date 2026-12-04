#!/usr/bin/env python3
"""Model selected S3 write preconditions using two local SQLite connections."""

from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory


def current(db, key):
    row = db.execute("SELECT etag FROM objects WHERE object_key = ?", (key,)).fetchone()
    return row[0] if row else None


def create_if_absent(db, key, etag):
    with db:
        result = db.execute(
            """INSERT INTO objects VALUES (?, ?)
               ON CONFLICT(object_key) DO UPDATE SET etag = excluded.etag
               WHERE objects.etag IS NULL""",
            (key, etag),
        )
        return 200 if result.rowcount else 412


def replace_if_match(db, key, expected, etag):
    with db:
        result = db.execute(
            "UPDATE objects SET etag = ? WHERE object_key = ? AND etag = ?",
            (etag, key, expected),
        )
        if result.rowcount:
            return 200
        return 404 if current(db, key) is None else 412


def verify(name, actual, expected):
    if actual != expected:
        raise SystemExit(f"{name}: expected {expected!r}, received {actual!r}")
    print(f"{name}: {actual}")


def run(a, b):
    key = "release/manifest.json"
    retired = "release/retired.json"
    with a:
        a.execute("CREATE TABLE objects (object_key TEXT PRIMARY KEY, etag TEXT)")
        # NULL is our teaching representation of an existing delete marker.
        a.execute("INSERT INTO objects VALUES (?, NULL)", (retired,))

    verify("1. create on absent key", (create_if_absent(a, key, "A"), current(b, key)), (200, "A"))
    verify("2. second create leaves A", (create_if_absent(b, key, "B"), current(a, key)), (412, "A"))
    a_read, b_read = current(a, key), current(b, key)
    verify("3. writers read same validator", (a_read, b_read), ("A", "A"))
    verify("4. first matching update commits", (replace_if_match(a, key, a_read, "C"), current(b, key)), (200, "C"))
    verify("5. stale update preserves C", (replace_if_match(b, key, b_read, "D"), current(a, key)), (412, "C"))
    verify("6. update against delete marker", (replace_if_match(b, retired, "old", "E"), current(a, retired)), (404, None))
    verify("7. create over delete marker", (create_if_absent(a, retired, "F"), current(b, retired)), (200, "F"))
    verify("8. match on never-created key", (replace_if_match(a, "release/missing", "A", "G"),
                                            current(b, "release/missing")), (404, None))


def main():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "training.db"
        with closing(sqlite3.connect(path)) as a, closing(sqlite3.connect(path)) as b:
            run(a, b)
    print(f"8 checks passed using SQLite {sqlite3.sqlite_version}")


if __name__ == "__main__":
    main()
