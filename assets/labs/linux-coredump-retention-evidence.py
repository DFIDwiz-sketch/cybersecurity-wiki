"""Local Linux wait-status controls and synthetic coredumpctl evidence.

The only signaled process is this script's disposable nondumpable child.
No core file or systemd configuration is read or changed.
"""
import ctypes
import os
import signal
import sys


PR_SET_DUMPABLE = 4


def wait_status(abort):
    pid = os.fork()
    if pid == 0:
        if not abort:
            os._exit(128 + signal.SIGABRT)
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            prctl = libc.prctl
            prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
            prctl.restype = ctypes.c_int
            if prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
                os._exit(125)
            signal.signal(signal.SIGABRT, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGABRT})
            os.kill(os.getpid(), signal.SIGABRT)
        finally:
            os._exit(126)
    return os.waitpid(pid, 0)[1]


def outcome(status):
    if os.WIFEXITED(status):
        return "exit", os.WEXITSTATUS(status), False
    if os.WIFSIGNALED(status):
        return "signal", os.WTERMSIG(status), os.WCOREDUMP(status)
    raise RuntimeError("unexpected wait status")


def classify(corefile):
    if corefile is None:
        return "no-row-in-scope"
    return {
        "present": "external-payload-accessible",
        "journal": "journal-stored",
        "truncated": "partial-payload",
        "error": "payload-access-error",
        "missing": "prior-external-payload-gone",
        "none": "payload-not-stored",
        "-": "payload-not-available",
    }[corefile]


def check(label, actual, expected):
    if actual != expected:
        raise RuntimeError(f"{label}: expected {expected!r}, got {actual!r}")
    print(f"{label}: {actual}")


def main():
    if sys.platform != "linux" or not hasattr(os, "WCOREDUMP"):
        sys.exit("This exercise needs Linux and os.WCOREDUMP.")
    check("wait/explicit-exit", outcome(wait_status(abort=False)),
          ("exit", 128 + signal.SIGABRT, False))
    check("wait/nondumpable-abort", outcome(wait_status(abort=True)),
          ("signal", signal.SIGABRT, False))
    fixtures = (
        ("file-accessible", "present", "external-payload-accessible"),
        ("stored-in-journal", "journal", "journal-stored"),
        ("size-limited", "truncated", "partial-payload"),
        ("access-problem", "error", "payload-access-error"),
        ("removed-file", "missing", "prior-external-payload-gone"),
        ("never-stored", "none", "payload-not-stored"),
        ("unavailable", "-", "payload-not-available"),
        ("empty-query", None, "no-row-in-scope"),
    )
    for label, value, expected in fixtures:
        check(f"synthetic/{label}", classify(value), expected)
    print("10/10 checks matched.")


if __name__ == "__main__":
    main()
