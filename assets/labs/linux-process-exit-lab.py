#!/usr/bin/env python3
"""Compare real Linux child wait results with Bash exit statuses."""

import os
import shutil
import signal
import subprocess
import sys


def check(name, actual, expected):
    if actual != expected:
        raise SystemExit(f"{name}: expected {expected!r}, got {actual!r}")
    print(f"{name:<27} {actual}")


def child_status(exit_code=None):
    pid = os.fork()
    if pid == 0:
        if exit_code is not None:
            os._exit(exit_code)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
        os.kill(os.getpid(), signal.SIGTERM)
        os._exit(99)
    try:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        reason = {
            os.CLD_EXITED: "CLD_EXITED",
            os.CLD_KILLED: "CLD_KILLED",
            os.CLD_DUMPED: "CLD_DUMPED",
        }.get(info.si_code, info.si_code)
        return reason, info.si_status
    finally:
        os.waitpid(pid, 0)


def bash_result(bash, body):
    # Fixed commands only. Keep caller startup files and shell settings out.
    env = {"PATH": os.defpath, "LC_ALL": "C"}
    return subprocess.run(
        [bash, "--noprofile", "--norc", "-c", body],
        capture_output=True, text=True, env=env, timeout=5, check=True,
    ).stdout.strip()


def main():
    if not sys.platform.startswith("linux"):
        raise SystemExit("Use Linux for the fork and waitid controls.")
    bash = shutil.which("bash")
    if bash is None:
        raise SystemExit("Bash must be installed and available in PATH.")
    check("waitid: exit 0", child_status(0), ("CLD_EXITED", 0))
    check("waitid: exit 143", child_status(143), ("CLD_EXITED", 143))
    check("waitid: SIGTERM", child_status(), ("CLD_KILLED", signal.SIGTERM.value))
    check("Bash: exit 143",
          bash_result(bash, """(exit 143); printf '%s\n' "$?" """), "143")
    check("Bash: SIGTERM",
          bash_result(bash, """(kill -TERM "$BASHPID") 2>/dev/null; printf '%s\n' "$?" """),
          "143")
    pipeline = """(exit 7) | (exit 0); printf '%s | %s\n' "$?" "${PIPESTATUS[*]}" """
    check("Bash: default pipeline", bash_result(bash, "set +o pipefail; " + pipeline),
          "0 | 7 0")
    check("Bash: pipefail pipeline", bash_result(bash, "set -o pipefail; " + pipeline),
          "7 | 7 0")
    print("PASS 7/7 Linux waitid and Bash controls")


if __name__ == "__main__":
    main()
