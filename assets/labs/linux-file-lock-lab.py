#!/usr/bin/env python3
"""Exercise Linux advisory locks on disposable files, without network access."""

import errno
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def acquire(fd, family):
    flags = fcntl.LOCK_EX | fcntl.LOCK_NB
    if family == "flock":
        fcntl.flock(fd, flags)
    else:
        fcntl.lockf(fd, flags, 4, 0, os.SEEK_SET)


def probe(path, family):
    with open(path, "r+b") as file:
        try:
            acquire(file.fileno(), family)
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
                raise
            return "busy"
        return "acquired"


def compare(label, observed, expected):
    if observed != expected:
        raise SystemExit(f"{label}: expected {expected!r}, got {observed!r}")
    print(f"{label}: {observed}")


def child(path, family):
    result = subprocess.run(
        [sys.executable, __file__, "--probe", family, str(path)],
        check=True, capture_output=True, text=True, timeout=8,
    )
    return result.stdout.strip()


def identity(info):
    return f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"


def experiment():
    with tempfile.TemporaryDirectory(prefix="lock-evidence-") as directory:
        path = Path(directory) / "queue.lock"
        path.write_bytes(b"LOCK")
        old_name = path.with_name("prior.lock")

        with path.open("r+b") as original:
            acquire(original.fileno(), "flock")
            print(f"holder object: {identity(os.fstat(original.fileno()))}")
            duplicate = os.dup(original.fileno())
            try:
                original.close()
                compare("same-object-flock", child(path, "flock"), "busy")
                compare("different-family-posix", child(path, "posix"), "acquired")
                path.rename(old_name)
                path.write_bytes(b"NEW!")
                compare("same-path-new-object",
                        identity(path.stat()) != identity(os.fstat(duplicate)), True)
                compare("replacement-flock", child(path, "flock"), "acquired")
                compare("retained-object-flock", child(old_name, "flock"), "busy")
            finally:
                os.close(duplicate)

        compare("last-reference-closed", child(old_name, "flock"), "acquired")

        with path.open("r+b") as original:
            acquire(original.fileno(), "posix")
            compare("overlapping-posix", child(path, "posix"), "busy")
            with path.open("rb"):
                pass
            compare("posix-after-unrelated-close", child(path, "posix"), "acquired")
        print("8 controls passed.")


if __name__ == "__main__":
    if not sys.platform.startswith("linux"):
        raise SystemExit("Use local Linux with ordinary advisory locking.")
    if len(sys.argv) == 4 and sys.argv[1] == "--probe":
        print(probe(sys.argv[3], sys.argv[2]))
    elif len(sys.argv) == 1:
        experiment()
    else:
        raise SystemExit("Run this lab with no arguments.")
