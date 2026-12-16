"""Exercise SQLite rollback-journal acquisition on generated files only."""
from contextlib import closing
from hashlib import sha256
import multiprocessing
import os
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory


RECORD_COUNT = 120
MAGIC = bytes.fromhex("d9 d5 05 f9 20 a1 63 d7")


def sidecar(db):
    return db.with_name(db.name + "-journal")


def writer(db, mode):
    conn = sqlite3.connect(db)
    selected = conn.execute(f"PRAGMA journal_mode={mode}").fetchone()[0]
    if selected.upper() != mode:
        conn.close()
        raise RuntimeError(f"requested {mode}, selected {selected}")
    conn.execute("PRAGMA synchronous=FULL")
    return conn


def seed(db, mode):
    with closing(writer(db, mode)) as conn:
        conn.execute("CREATE TABLE notes (status TEXT, padding TEXT)")
        conn.executemany(
            "INSERT INTO notes VALUES ('before', ?)",
            [("x" * 3500,) for _ in range(RECORD_COUNT)],
        )
        conn.commit()


def stop_during_write(db):
    # A small cache allows dirty pages from this owned database to spill.
    conn = writer(db, "DELETE")
    conn.execute("PRAGMA cache_size=5")
    conn.execute("PRAGMA cache_spill=ON")
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("UPDATE notes SET status='during'")
    # End only this child process without commit or normal SQLite close.
    os._exit(23)


def file_digest(path):
    return sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run_lab():
    with TemporaryDirectory(prefix="sqlite-rollback-lab-") as directory:
        root = Path(directory)
        for mode in ("DELETE", "TRUNCATE", "PERSIST"):
            db = root / f"{mode.lower()}.sqlite"
            seed(db, mode)
            j = sidecar(db)
            if mode == "DELETE":
                require(not j.exists(), "DELETE journal still present")
                print("1 DELETE: journal absent after clean commit")
            elif mode == "TRUNCATE":
                require(j.stat().st_size == 0, "TRUNCATE journal not empty")
                print("2 TRUNCATE: journal present with zero length")
            else:
                data = j.read_bytes()
                require(len(data) > 28 and data[:28] == bytes(28),
                        "PERSIST example does not have a zeroed header")
                print("3 PERSIST: journal retains bytes with a zeroed header")

        db = root / "interrupted.sqlite"
        seed(db, "DELETE")
        baseline = file_digest(db)
        proc = multiprocessing.get_context("spawn").Process(
            target=stop_during_write, args=(db,)
        )
        proc.start()
        proc.join()
        require(proc.exitcode == 23, f"child exit status {proc.exitcode}")
        proc.close()
        j = sidecar(db)
        with j.open("rb") as stream:
            head = stream.read(8)
        require(j.stat().st_size > 512 and head == MAGIC,
                "journal lacks the expected size or header")
        require(file_digest(db) != baseline,
                "dirty pages did not spill into the main file")
        print("4 Interrupted write: valid magic and changed main bytes")

        fingerprints = {file.name: file_digest(file) for file in (db, j)}
        for name in ("readonly", "recovery"):
            copy_dir = root / name
            copy_dir.mkdir()
            shutil.copyfile(db, copy_dir / db.name)
            shutil.copyfile(j, copy_dir / j.name)

        read_db = root / "readonly" / db.name
        try:
            with closing(sqlite3.connect(read_db.as_uri() + "?mode=ro", uri=True)) as conn:
                conn.execute("SELECT count(*) FROM notes").fetchone()
        except sqlite3.OperationalError as exc:
            require(exc.sqlite_errorname == "SQLITE_READONLY_ROLLBACK",
                    f"unexpected read-only result: {exc.sqlite_errorname}")
        else:
            raise RuntimeError("read-only copy unexpectedly opened")
        print("5 Read-only copy: SQLITE_READONLY_ROLLBACK")

        work_db = root / "recovery" / db.name
        with closing(sqlite3.connect(work_db.as_uri() + "?mode=rw", uri=True)) as conn:
            rows = conn.execute(
                "SELECT status, count(*) FROM notes GROUP BY status"
            ).fetchall()
            check = conn.execute("PRAGMA quick_check").fetchall()
        require(rows == [("before", RECORD_COUNT)] and check == [("ok",)],
                f"unexpected recovered view: {rows!r}, {check!r}")
        require(not sidecar(work_db).exists(), "recovery copy still has journal")
        require(all(
            file_digest(folder / file.name) == fingerprints[file.name]
            for folder in (root, root / "readonly")
            for file in (db, j)
        ), "source copies or read-only copies changed")
        print("6 Recovery copy: 120 baseline rows, quick_check ok, source hashes match")
        print(f"6/6 checks matched on SQLite {sqlite3.sqlite_version}.")


if __name__ == "__main__":
    run_lab()
