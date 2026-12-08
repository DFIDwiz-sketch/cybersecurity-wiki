"""Compare Linux file metadata during a local, isolated file lifecycle."""

import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time


def gnu_stat(path):
    return subprocess.check_output(
        ["stat", "--printf", r"dev=%d inode=%i mode=%a\n  atime=%x\n  mtime=%y\n  ctime=%z\n  btime=%w\n",
         "--", str(path)],
        text=True,
        env={**os.environ, "TZ": "UTC0", "LC_ALL": "C"},
    )


def snapshot(label, path):
    print(f"{label}\n  {gnu_stat(path).rstrip()}")
    return path.stat()


def identity(st):
    return st.st_dev, st.st_ino


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    with tempfile.TemporaryDirectory(prefix="inode-time-lab-") as tmp:
        live = Path(tmp) / "report.txt"
        stage = Path(tmp) / "report.new"
        live.write_bytes(b"daily report\n")
        live.chmod(0o600)
        created = snapshot("1. create", live)

        time.sleep(1.1)
        with live.open("ab") as stream:
            stream.write(b"reviewed\n")
        written = snapshot("2. append", live)

        time.sleep(1.1)
        live.chmod(0o640)
        changed = snapshot("3. chmod", live)

        time.sleep(1.1)
        payload = live.read_bytes()
        observed = snapshot("4. read", live)

        time.sleep(1.1)
        stage.write_bytes(payload)
        before_publish = snapshot("5. stage a separate file", stage)
        old_hash = sha256(live)
        os.replace(stage, live)
        published = snapshot("6. replace at the original path", live)

        checks = {
            "append leaves the same object and advances mtime and ctime": (
                identity(created) == identity(written)
                and written.st_mtime_ns > created.st_mtime_ns
                and written.st_ctime_ns > created.st_ctime_ns
            ),
            "chmod updates mode and ctime with mtime unchanged": (
                identity(written) == identity(changed)
                and stat.S_IMODE(changed.st_mode) == 0o640
                and changed.st_ctime_ns > written.st_ctime_ns
                and changed.st_mtime_ns == written.st_mtime_ns
            ),
            "read leaves data and status timestamps unchanged": (
                observed.st_mtime_ns == changed.st_mtime_ns
                and observed.st_ctime_ns == changed.st_ctime_ns
            ),
            "the pathname now resolves to the staged inode with matching bytes": (
                identity(changed) != identity(published) == identity(before_publish)
                and old_hash == sha256(live)
            ),
        }
        for label, ok in checks.items():
            print(f"{'PASS' if ok else 'CHECK ENVIRONMENT'} · {label}")
        print(f"Read advanced atime: {observed.st_atime_ns > changed.st_atime_ns}")
        return int(not all(checks.values()))


if __name__ == "__main__":
    raise SystemExit(main())
