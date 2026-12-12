#!/usr/bin/env python3
"""Exercise checkpoint boundaries with temporary SQLite and synthetic events.

No journal access and no network. The fixture deliberately uses one stream
with a stable event identifier and deterministic order.
"""
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


class SimulatedStop(Exception):
    """Stop at a selected boundary between durable transactions."""


def restart(connection, retained):
    """Return candidates, or stop and report an unverified anchor."""
    anchor = connection.execute("SELECT event FROM checkpoint").fetchone()[0]
    if anchor is None:
        return "start", retained
    if anchor not in retained:
        return "anchor missing", ()
    return "exact", retained[retained.index(anchor) + 1:]


def save(connection, event):
    with connection:
        connection.execute("UPDATE checkpoint SET event = ?", (event,))


def ingest(connection, event):
    with connection:
        connection.execute("INSERT OR IGNORE INTO sink VALUES (?)", (event,))


def scenario(path, mode, retained):
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE sink (event TEXT PRIMARY KEY)")
        connection.execute("CREATE TABLE checkpoint (event TEXT)")
        connection.execute("INSERT INTO checkpoint VALUES ('A')")
        connection.execute("INSERT INTO sink VALUES ('A')")

    try:
        with closing(sqlite3.connect(path)) as connection:
            if mode == "early":
                save(connection, "B")
                raise SimulatedStop
            if mode in ("normal", "late"):
                ingest(connection, "B")
                if mode == "late":
                    raise SimulatedStop
                save(connection, "B")
    except SimulatedStop:
        pass

    with closing(sqlite3.connect(path)) as connection:
        state, candidates = restart(connection, retained)
        for event in candidates:
            ingest(connection, event)
            save(connection, event)
        indexed = tuple(event for (event,) in connection.execute("SELECT event FROM sink ORDER BY event"))
    return state, candidates, indexed


def main():
    cases = (
        ("normal", ("A", "B", "C"), ("exact", ("C",), ("A", "B", "C"))),
        ("early", ("A", "B", "C"), ("exact", ("C",), ("A", "C"))),
        ("late", ("A", "B", "C"), ("exact", ("B", "C"), ("A", "B", "C"))),
        ("retained", ("B", "C"), ("anchor missing", (), ("A",))),
        ("empty", (), ("anchor missing", (), ("A",))),
    )
    with TemporaryDirectory(prefix="journal-checkpoint-") as directory:
        for mode, retained, expected in cases:
            result = scenario(Path(directory) / f"{mode}.sqlite", mode, retained)
            if result != expected:
                raise SystemExit(f"{mode}: expected {expected!r}, observed {result!r}")
            print(f"{mode:8}: seek={result[0]}, replay={','.join(result[1]) or '-'}, sink={','.join(result[2])}")

    print(f"{len(cases)} checkpoint cases matched")


if __name__ == "__main__":
    main()
