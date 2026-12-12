"""Evaluate isolated OpenSSH client settings and classify fictional observations."""

from pathlib import Path
import shutil
import subprocess
import tempfile


def effective_forwarding(config, host):
    result = subprocess.run(
        ["ssh", "-F", str(config), "-G", host],
        check=True, capture_output=True, text=True,
    )
    return next(
        line.split(maxsplit=1)[1]
        for line in result.stdout.splitlines()
        if line.startswith("forwardagent ")
    )


def classify(socket_path, list_status, destination_key_match):
    """The destination match is independently linked in the fictional data."""
    if destination_key_match:
        return "credential-used-mechanism-unknown"
    if not socket_path:
        return "no-path-observed"
    if list_status == 2:
        return "agent-unreachable"
    if list_status == 1:
        return "agent-replied-no-identities-in-fixture"
    if list_status == 0:
        return "identities-listed"
    return "path-only"


def main():
    if shutil.which("ssh") is None:
        print("Install the OpenSSH client and make ssh available on PATH.")
        return 1

    config_text = """Host scoped.invalid
    ForwardAgent yes
Host *
    ForwardAgent no
"""
    checks = []
    with tempfile.TemporaryDirectory(prefix="ssh-agent-evidence-") as folder:
        config = Path(folder) / "ssh_config"
        config.write_text(config_text, encoding="utf-8")
        # Supply a controlled configuration. Evaluation mode makes no connection.
        for host, expected in (("scoped.invalid", "yes"), ("other.invalid", "no")):
            observed = effective_forwarding(config, host)
            checks.append((host, observed, expected))

    # All paths and listing outcomes below are fictional. They are never accessed.
    socket = "/fictional/agent.sock"
    cases = [
        ("no variable", None, None, False, "no-path-observed"),
        ("path only", socket, None, False, "path-only"),
        ("stale path", socket, 2, False, "agent-unreachable"),
        ("empty agent reply", socket, 1, False, "agent-replied-no-identities-in-fixture"),
        ("listed fingerprints", socket, 0, False, "identities-listed"),
        ("independent destination acceptance", socket, 0, True, "credential-used-mechanism-unknown"),
    ]
    for label, path, status, match, expected in cases:
        checks.append((label, classify(path, status, match), expected))

    passed = 0
    for label, observed, expected in checks:
        if observed == expected:
            passed += 1
            print(f"PASS {label}: {observed}")
        else:
            print(f"FAIL {label}: expected {expected}, observed {observed}")
    print(f"{passed}/{len(checks)} checks matched (2 configuration, 6 fictional).")
    return int(passed != len(checks))


if __name__ == "__main__":
    raise SystemExit(main())
