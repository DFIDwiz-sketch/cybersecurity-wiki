"""Review fictional systemd evidence or inspect the watchdog environment using libsystemd."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


def classify(case):
    if case["manager_result"] != "watchdog":
        return "other-result"
    previous = case["failed_run"]
    replacement = case.get("replacement")
    if replacement and replacement["boot"] != previous["boot"]:
        return "boot-changed"
    if case.get("later_manager_result") == "start-limit-hit":
        return "watchdog-start-limit"
    if replacement and replacement["invocation"] != previous["invocation"]:
        if case.get("workload_check") == "success":
            return "watchdog-recovered"
        return "restart-health-unverified"
    if case.get("restart_scheduled"):
        return "restart-unverified"
    if case.get("app_explicit_trigger"):
        return "watchdog-explicit-trigger"
    return "watchdog-result-only"


def library_demo():
    # The child owns a synthetic environment. No notification socket is used.
    child = """
from ctypes import CDLL, POINTER, byref, c_int, c_uint64
import os

enabled = CDLL("libsystemd.so.0").sd_watchdog_enabled
enabled.argtypes = [c_int, POINTER(c_uint64)]
enabled.restype = c_int

os.environ.pop("WATCHDOG_USEC", None)
os.environ.pop("WATCHDOG_PID", None)
interval = c_uint64()
if enabled(0, byref(interval)) != 0:
    raise SystemExit("unexpected watchdog without an interval")
print("no interval: disabled")

os.environ["WATCHDOG_USEC"] = "12000000"
os.environ["WATCHDOG_PID"] = str(os.getpid())
if enabled(0, byref(interval)) != 1 or interval.value != 12000000:
    raise SystemExit("unexpected result for matching PID")
print("matching PID: 12000000 microseconds")

os.environ["WATCHDOG_PID"] = str(os.getppid())
if enabled(0, byref(interval)) != 0:
    raise SystemExit("unexpected watchdog for another PID")
print("different PID: disabled")
"""
    subprocess.run([sys.executable, "-c", child], check=True, timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("timelines", type=Path, nargs="?")
    parser.add_argument("--library-demo", action="store_true")
    args = parser.parse_args()
    if args.library_demo:
        if args.timelines is not None:
            parser.error("--library-demo does not use a timeline file")
        library_demo()
        return
    if args.timelines is None:
        parser.error("supply a timeline file or use --library-demo")
    for case in json.loads(args.timelines.read_text(encoding="utf-8")):
        print(f"{case['id']} {classify(case)}")


if __name__ == "__main__":
    main()
