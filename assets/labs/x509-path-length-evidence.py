#!/usr/bin/env python3
"""Build isolated synthetic certificate paths and compare OpenSSL decisions."""

import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def openssl(work, *args, check=True):
    return subprocess.run(
        ["openssl", *args], cwd=work, check=check,
        capture_output=True, text=True,
    )


def issue(work, label, cn, issuer=None, *, ca_length=None, bad_usage=False):
    """Create a fresh private key and issue one short-lived lab certificate."""
    key = f"{label}.key"
    csr = f"{label}.csr"
    pem = f"{label}.pem"
    openssl(work, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", f"/CN={cn}", "-keyout", key, "-out", csr)

    extensions = ["subjectKeyIdentifier=hash"]
    if issuer:
        extensions.append("authorityKeyIdentifier=keyid:always")
    if ca_length is None:
        extensions.extend([
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature",
            "extendedKeyUsage=serverAuth",
            "subjectAltName=DNS:app.example.test",
        ])
    else:
        extensions.append(f"basicConstraints=critical,CA:TRUE,pathlen:{ca_length}")
        usage = "digitalSignature" if bad_usage else "keyCertSign,cRLSign"
        extensions.append(f"keyUsage=critical,{usage}")
    (work / f"{label}.ext").write_text("\n".join(extensions) + "\n", encoding="ascii")

    issuer_args = (["-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key",
                    "-CAserial", f"{issuer}.srl", "-CAcreateserial"] if issuer
                   else ["-signkey", key])
    openssl(work, "x509", "-req", "-in", csr, "-days", "2", "-sha256",
            "-extfile", f"{label}.ext", *issuer_args, "-out", pem)


def verify(work, leaf, intermediates, *, extra=()):
    chain_args = []
    if intermediates:
        path = work / "intermediates.pem"
        path.write_bytes(b"".join(
            (work / f"{label}.pem").read_bytes() for label in intermediates
        ))
        chain_args = ["-untrusted", path.name]
    return openssl(
        work, "verify", "-x509_strict", "-show_chain", "-purpose", "sslserver",
        "-CAfile", "root.pem", "-no-CApath", "-no-CAstore",
        *chain_args, *extra, f"{leaf}.pem", check=False,
    )


def run_cases(work):
    issue(work, "root", "Training Root", ca_length=4)
    issue(work, "zero", "Issuing CA", "root", ca_length=0)
    issue(work, "direct", "Direct leaf", "zero")
    issue(work, "delegated", "Delegated CA", "zero", ca_length=0)
    issue(work, "too_deep", "Deep leaf", "delegated")
    issue(work, "rollover", "Issuing CA", "zero", ca_length=0)
    issue(work, "rolled", "Rolled leaf", "rollover")
    issue(work, "wide", "Allowed Parent CA", "root", ca_length=1)
    issue(work, "child", "Allowed Child CA", "wide", ca_length=0)
    issue(work, "allowed", "Allowed leaf", "child")
    issue(work, "bad_usage", "No Signing CA", "root", ca_length=0, bad_usage=True)
    issue(work, "bad_leaf", "Bad usage leaf", "bad_usage")

    hostname = ("-verify_hostname", "app.example.test")
    cases = [
        ("direct leaf under pathlen:0", "direct", ("zero",), hostname, None),
        ("non-self-issued CA under pathlen:0", "too_deep", ("delegated", "zero"),
         hostname, "path length constraint exceeded"),
        ("self-issued rollover under pathlen:0", "rolled", ("rollover", "zero"),
         hostname, None),
        ("one subordinate CA under pathlen:1", "allowed", ("child", "wide"),
         hostname, None),
        ("rollover exceeds local depth cap", "rolled", ("rollover", "zero"),
         (*hostname, "-verify_depth", "1"), "certificate chain too long"),
        ("issuer certificate missing", "direct", (), hostname,
         "unable to get local issuer certificate"),
        ("issuer without keyCertSign", "bad_leaf", ("bad_usage",), hostname,
         "key usage"),
        ("valid CA path but wrong service name", "direct", ("zero",),
         ("-verify_hostname", "other.example.test"), "hostname mismatch"),
    ]
    passed = 0
    for name, leaf, chain, extra, error in cases:
        result = verify(work, leaf, chain, extra=extra)
        output = (result.stdout + result.stderr).strip()
        expected = (result.returncode == 0 if error is None
                    else result.returncode != 0 and error in output.lower())
        if expected:
            print(f"PASS {name}")
            passed += 1
        else:
            print(f"FAIL {name}: {output}")
    print(f"{passed} synthetic checks passed.")
    return 0 if passed == len(cases) else 1


def main():
    if shutil.which("openssl") is None:
        print("OpenSSL 3.x CLI is required.", file=sys.stderr)
        return 2
    try:
        with TemporaryDirectory(prefix="x509-path-lab-") as directory:
            work = Path(directory)
            print(openssl(work, "version").stdout.strip())
            return run_cases(work)
    except subprocess.CalledProcessError as error:
        print(error.stderr.strip(), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
