"""Exercise DNS name constraints with a disposable OpenSSL certificate chain."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def openssl(directory, *args, check=True):
    return subprocess.run(
        ["openssl", *args],
        cwd=directory,
        env={**os.environ, "LC_ALL": "C"},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=check,
        timeout=20,
    )


def request(directory, label):
    openssl(directory, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", f"/CN={label}", "-keyout", f"{label}.key", "-out", f"{label}.csr")


def sign(directory, label, issuer, serial, extensions):
    config = Path(directory, f"{label}.conf")
    config.write_text(extensions, encoding="ascii")
    openssl(directory, "x509", "-req", "-in", f"{label}.csr",
            "-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key",
            "-set_serial", str(serial), "-days", "1", "-sha256",
            "-extfile", config.name, "-out", f"{label}.pem")


def main():
    cases = [
        ("allowed", ["api.apps.example"], "api.apps.example", None),
        ("apex", ["apps.example"], "apps.example", None),
        ("excluded", ["api.blocked.apps.example"], "api.blocked.apps.example", "excluded subtree violation"),
        ("outside", ["api.other.example"], "api.other.example", "permitted subtree violation"),
        ("mixed", ["api.apps.example", "api.other.example"], "api.apps.example", "permitted subtree violation"),
        ("wrong-host", ["api.apps.example"], "other.apps.example", "hostname mismatch"),
        ("excluded-apex", ["blocked.apps.example"], "blocked.apps.example", "excluded subtree violation"),
    ]
    inter_config = """basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
nameConstraints=critical,permitted;DNS:apps.example,excluded;DNS:blocked.apps.example
"""
    leaf_config = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
"""

    with TemporaryDirectory(prefix="pki-constraints-") as directory:
        print(openssl(directory, "version").stdout.strip())
        openssl(directory, "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-subj", "/CN=Disposable Lab Root", "-keyout", "root.key",
                "-out", "root.pem", "-days", "2", "-set_serial", "1",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash")
        request(directory, "intermediate")
        sign(directory, "intermediate", "root", 2, inter_config)
        for serial, (name, sans, hostname, expected_error) in enumerate(cases, 10):
            request(directory, name)
            san = ",".join(f"DNS:{host}" for host in sans)
            sign(directory, name, "intermediate", serial,
                 leaf_config + f"subjectAltName={san}\n")
            verification = openssl(
                directory, "verify", "-CAfile", "root.pem", "-no-CApath", "-no-CAstore",
                "-untrusted", "intermediate.pem", "-x509_strict", "-purpose", "sslserver",
                "-verify_hostname", hostname, f"{name}.pem", check=False,
            )
            passed = verification.returncode == 0
            observed = verification.stdout.strip()
            if expected_error is None and passed:
                print(f"{name}: accepted")
            elif expected_error and not passed and expected_error in observed.lower():
                print(f"{name}: rejected ({expected_error})")
            else:
                raise SystemExit(f"{name}: unexpected result (exit {verification.returncode})\n{observed}")


if __name__ == "__main__":
    main()
