"""Test OpenSSH host certificates over a local subprocess's standard I/O."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory


NAME = "backup.lab.example"


def run(args):
    return subprocess.run(
        args, check=True, capture_output=True, text=True, timeout=10
    ).stdout


def sign(root, serial, principal, validity):
    run([
        "ssh-keygen", "-q", "-s", str(root / "ca"), "-I", "wiki-host-demo",
        "-z", str(serial), "-h", "-n", principal, "-V", validity, str(root / "host.pub"),
    ])


def check(root, daemon, label, pattern, ca_name, expected, accepted, verbose):
    known = root / "known_hosts"
    known.write_text(f"@cert-authority {pattern} " + (root / f"{ca_name}.pub").read_text())
    proxy = shlex.join([daemon, "-i", "-e", "-f", str(root / "sshd.conf")])
    result = subprocess.run(
        [
            "ssh", "-T", "-vv", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"UserKnownHostsFile={known}", "-o", f"HostKeyAlias={NAME}",
            "-o", "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com",
            "-o", "PreferredAuthentications=none", "-o", "IdentityAgent=none", "-o", "IdentityFile=none",
            "-o", f"ProxyCommand={proxy}", NAME,
        ],
        env={**os.environ, "LC_ALL": "C"}, text=True, capture_output=True, timeout=10,
    )
    trace = result.stderr
    reached_user_auth = "Authentications that can continue" in trace
    found_ca = "Found CA key" in trace
    if (
        result.returncode != 255 or expected not in trace
        or reached_user_auth != accepted or (accepted and not found_ca)
    ):
        raise RuntimeError(f"{label}: unexpected host decision (exit {result.returncode})\n{trace}")
    print(f"{label}: {'host accepted; user denied' if accepted else 'host rejected'}")
    if verbose:
        for line in trace.splitlines():
            if any(marker in line for marker in ["Found CA key", "Certificate invalid", "No matching CA found", "Permission denied"]):
                print(f"  {line}")


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", action="store_true", help="print relevant host-check lines")
    args = parser.parse_args()
    daemon = shutil.which("sshd")
    if not daemon:
        raise SystemExit("OpenSSH sshd must be present in PATH.")
    with TemporaryDirectory(prefix="wiki-hostcert-", dir="/tmp") as temp:
        root = Path(temp)
        for key in ("host", "ca", "other-ca"):
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / key)])
        (root / "sshd.conf").write_text(
            f"HostKey {root / 'host'}\nHostCertificate {root / 'host-cert.pub'}\n"
            "UsePAM no\nUseDNS no\nPasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\nPubkeyAuthentication no\n"
        )
        sign(root, 42, NAME, "-5m:+15m")
        listing = run(["ssh-keygen", "-L", "-f", str(root / "host-cert.pub")])
        if "host certificate" not in listing or NAME not in listing:
            raise RuntimeError("The certificate did not contain the expected type and name.")
        check(root, daemon, "matching-ca-and-name", NAME, "ca", "Permission denied", True, args.trace)
        check(root, daemon, "different-ca", NAME, "other-ca", "No matching CA found", False, args.trace)
        check(root, daemon, "outside-ca-scope", "other.lab.example", "ca", "No matching CA found", False, args.trace)
        sign(root, 43, "other.lab.example", "-5m:+15m")
        check(root, daemon, "wrong-principal", NAME, "ca", "not a listed principal", False, args.trace)
        sign(root, 44, NAME, "-2h:-1h")
        check(root, daemon, "expired", NAME, "ca", "expired", False, args.trace)


if __name__ == "__main__":
    main()
