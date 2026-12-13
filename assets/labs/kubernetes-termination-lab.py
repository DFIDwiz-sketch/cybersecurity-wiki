#!/usr/bin/env python3
"""Observe exit status and signal termination in child processes on Linux."""

import signal
import subprocess
import sys


def main():
    if not sys.platform.startswith("linux"):
        sys.exit("Run this lab on Linux with Python 3.")

    completed = subprocess.run([sys.executable, "-c", "pass"], timeout=5)
    explicit = subprocess.run([sys.executable, "-c", "raise SystemExit(137)"], timeout=5)

    # Use only a process created by this lab. No PID comes from the user.
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"]) as child:
        child.kill()
        signaled = child.wait(timeout=5)

    observed = (completed.returncode, explicit.returncode, signaled)
    if observed != (0, 137, -signal.SIGKILL):
        sys.exit(f"Unexpected direct wait results: {observed}")

    print("Normal completion          Python returncode: 0")
    print(f"Explicit exit              Python returncode: {explicit.returncode}")
    print(f"Lab sent SIGKILL           Python returncode: {signaled}")
    print(f"Bash-style mapping of -9:  {128 + abs(signaled)} (calculated)")
    print("PASS: numeric 137 alone cannot distinguish these two paths")


if __name__ == "__main__":
    main()
