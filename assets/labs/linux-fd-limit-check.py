#!/usr/bin/env python3
"""Exercise the Linux descriptor limit in one disposable process."""

import errno
import sys

if sys.platform != "linux":
    raise SystemExit("This exercise requires Linux.")

import fcntl
import os
import resource


def main():
    resource_id = resource.RLIMIT_NOFILE
    original_soft, hard = resource.getrlimit(resource_id)
    if original_soft != resource.RLIM_INFINITY and original_soft <= 40:
        raise SystemExit("Run in an ordinary test shell with a soft limit above 40.")

    held = []
    anchor = os.open("/dev/null", os.O_RDONLY)
    try:
        high = fcntl.fcntl(anchor, fcntl.F_DUPFD_CLOEXEC, 40)
        held.append(high)
    finally:
        os.close(anchor)

    try:
        resource.setrlimit(resource_id, (16, hard))
        os.fstat(high)
        soft_now, hard_now = resource.getrlimit(resource_id)
        if soft_now != 16 or hard_now != hard:
            raise RuntimeError("Unexpected limits")
        print(f"1 soft={soft_now} hard_unchanged=yes existing_high_fd={high} usable=yes")

        for _ in range(17):
            try:
                held.append(os.open("/dev/null", os.O_RDONLY))
            except OSError as error:
                if error.errno != errno.EMFILE:
                    raise
                if len(held) == 1:
                    raise RuntimeError("No spare low descriptor in this test process")
                print("2 next_open=EMFILE")
                break
        else:
            raise RuntimeError("Expected EMFILE with the soft limit set to 16")

        slot = held.pop()
        os.close(slot)
        reopened = os.open("/dev/null", os.O_RDONLY)
        held.append(reopened)
        if reopened != slot:
            raise RuntimeError(f"Expected slot {slot}, got {reopened}")
        print(f"3 closed_fd={slot} reopened_fd={reopened}")
    finally:
        for fd in reversed(held):
            os.close(fd)


if __name__ == "__main__":
    main()
