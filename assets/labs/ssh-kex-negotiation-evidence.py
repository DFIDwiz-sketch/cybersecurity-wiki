#!/usr/bin/env python3
"""Run isolated OpenSSH handshakes using disposable keys and local pipes.

Requires portable OpenSSH client and server binaries. No listener is opened,
no existing trust file is used, and no user credential is offered.
"""
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory

HYBRID = "mlkem768x25519-sha256"
CLASSICAL = "curve25519-sha256"
HOST = "kex-lab.invalid"


def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=15,
                          env={**os.environ, "LC_ALL": "C"})


def require_ok(args):
    result = run(args)
    if result.returncode:
        raise SystemExit(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def handshake(ssh, sshd, directory, client_kex, server_kex):
    config = directory / "sshd.conf"
    config.write_text(
        f'HostKey "{directory / "host"}"\n'
        f"KexAlgorithms {server_kex}\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n",
        encoding="utf-8",
    )
    require_ok([sshd, "-t", "-f", str(config)])
    return run([
        ssh, "-vv", "-T", "-F", os.devnull,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"GlobalKnownHostsFile={os.devnull}",
        "-o", f"UserKnownHostsFile={directory / 'known_hosts'}",
        "-o", "PreferredAuthentications=none",
        "-o", f"KexAlgorithms={client_kex}",
        "-o", f"ProxyCommand={shlex.join([sshd, '-i', '-e', '-f', str(config)])}",
        HOST, "true",
    ])


def check(result, expected):
    trace = result.stderr
    kex = re.search(r"debug1: kex: algorithm: (\S+)", trace)
    if expected is None:
        if result.returncode != 255 or "no matching key exchange method found" not in trace:
            raise SystemExit(f"Expected no shared KEX algorithm:\n{trace}")
        print("no overlap: key exchange rejected")
        return

    host_key = re.search(r"debug1: kex: host key algorithm: (\S+)", trace)
    if (result.returncode != 255 or not kex or kex.group(1) != expected or
            not host_key or host_key.group(1) != "ssh-ed25519" or
            "is known and matches" not in trace or "Permission denied" not in trace):
        raise SystemExit(f"Expected {expected}, verified host and no login:\n{trace}")
    print(f"{expected}: host verified; no user credential accepted")


def main():
    ssh = shutil.which("ssh")
    keygen = shutil.which("ssh-keygen")
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    if not ssh or not keygen or not Path(sshd).is_file():
        raise SystemExit("Install OpenSSH client and server tools in the authorized lab.")
    supported = require_ok([ssh, "-Q", "kex"]).splitlines()
    if any(algorithm not in supported for algorithm in (HYBRID, CLASSICAL)):
        raise SystemExit("This lab requires a build supporting both listed KEX algorithms.")

    with TemporaryDirectory(prefix="ssh-kex-lab-", dir="/tmp") as temp:
        directory = Path(temp)
        key = directory / "host"
        require_ok([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
        key_type, key_data, *_ = key.with_suffix(".pub").read_text().split()
        (directory / "known_hosts").write_text(
            f"{HOST} {key_type} {key_data}\n", encoding="utf-8",
        )
        # Keep the server list constant and reverse the client order.
        offered = f"{HYBRID},{CLASSICAL}"
        check(handshake(ssh, sshd, directory, offered, offered), HYBRID)
        check(handshake(ssh, sshd, directory, f"{CLASSICAL},{HYBRID}", offered), CLASSICAL)
        check(handshake(ssh, sshd, directory, HYBRID, CLASSICAL), None)
    print("3 isolated SSH handshake checks matched")


if __name__ == "__main__":
    main()
