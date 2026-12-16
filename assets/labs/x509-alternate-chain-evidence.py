"""Build an offline cross-signed X.509 lab using disposable OpenSSL keys."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


def openssl(work, *args):
    return subprocess.run(
        ["openssl", *args], cwd=work, text=True, capture_output=True, check=False
    )


def run(work, *args):
    result = openssl(work, *args)
    if result.returncode:
        raise RuntimeError(f"openssl {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def root(work, suffix, name):
    run(work, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={name}",
        "-days", "3", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext",
        "subjectKeyIdentifier=hash", "-keyout", f"root-{suffix}.key",
        "-out", f"root-{suffix}.pem")


def csr(work, stem, name):
    run(work, "req", "-new", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={name}",
        "-keyout", f"{stem}.key", "-out", f"{stem}.csr")


def sign(work, request, ca, key, target, config, serial):
    run(work, "x509", "-req", "-in", request, "-CA", ca, "-CAkey", key,
        "-set_serial", serial, "-days", "2", "-extfile", config, "-out", target)


def write_configs(work):
    (work / "ca.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n", encoding="ascii"
    )
    (work / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:service.example.test\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n", encoding="ascii"
    )


def check(label, ok, output=""):
    if not ok:
        raise RuntimeError(f"{label} failed:\n{output}")
    print(label)


def verify(work, label, trust, candidates, expected, suffix, *options):
    args = ["verify", "-show_chain", "-purpose", "sslserver", "-trusted", trust]
    if candidates:
        args += ["-untrusted", candidates]
    result = openssl(work, *args, *options, "leaf.pem")
    output = result.stdout + result.stderr
    accepted = result.returncode == 0
    verdict = "accepted" if accepted else "rejected"
    check(f"{label}: {verdict}", accepted == expected and suffix in output, output)


def main():
    if shutil.which("openssl") is None:
        sys.exit("OpenSSL 3.x is required on PATH.")
    with TemporaryDirectory(prefix="wiki-cross-signed-") as folder:
        work = Path(folder)
        print(run(work, "version").strip())
        root(work, "a", "Lab Root Alpha")
        root(work, "b", "Lab Root Beta")
        write_configs(work)
        csr(work, "intermediate", "Lab Issuing CA")
        sign(work, "intermediate.csr", "root-a.pem", "root-a.key", "inter-a.pem", "ca.ext", "1001")
        sign(work, "intermediate.csr", "root-b.pem", "root-b.key", "inter-b.pem", "ca.ext", "2001")
        csr(work, "leaf", "service.example.test")
        sign(work, "leaf.csr", "inter-a.pem", "intermediate.key", "leaf.pem", "leaf.ext", "3001")

        a_pub = run(work, "x509", "-in", "inter-a.pem", "-noout", "-pubkey")
        b_pub = run(work, "x509", "-in", "inter-b.pem", "-noout", "-pubkey")
        a_fp = run(work, "x509", "-in", "inter-a.pem", "-noout", "-fingerprint", "-sha256")
        b_fp = run(work, "x509", "-in", "inter-b.pem", "-noout", "-fingerprint", "-sha256")
        check("same intermediate public key, different certificate fingerprints",
              a_pub == b_pub and a_fp != b_fp)
        for combined, names in (
            ("server-a.pem", ("inter-a.pem", "root-a.pem")),
            ("both-roots.pem", ("root-a.pem", "root-b.pem")),
            ("alpha-first.pem", ("inter-a.pem", "inter-b.pem")),
            ("beta-first.pem", ("inter-b.pem", "inter-a.pem")),
        ):
            (work / combined).write_bytes(b"".join((work / n).read_bytes() for n in names))

        host = ("-verify_hostname", "service.example.test")
        verify(work, "Alpha client with Alpha path", "root-a.pem", "inter-a.pem",
               True, "Lab Root Alpha", *host)
        verify(work, "Beta client with Beta path, identical leaf", "root-b.pem",
               "inter-b.pem", True, "Lab Root Beta", *host)
        verify(work, "Beta client given only Alpha intermediate", "root-b.pem",
               "inter-a.pem", False, "unable to get local issuer certificate", *host)
        verify(work, "sending Alpha root does not make it trusted", "root-b.pem",
               "server-a.pem", False, "self-signed certificate", *host)
        verify(work, "missing intermediate", "root-a.pem", None,
               False, "unable to get local issuer certificate", *host)
        verify(work, "both roots allowed, Beta intermediate available", "both-roots.pem",
               "inter-b.pem", True, "Lab Root Beta", *host)
        verify(work, "Beta client with Alpha candidate first", "root-b.pem",
               "alpha-first.pem", False, "unable to get local issuer certificate", *host)
        verify(work, "Beta client with Beta candidate first", "root-b.pem",
               "beta-first.pem", True, "Lab Root Beta", *host)
        verify(work, "trusted path with wrong hostname", "root-a.pem", "inter-a.pem",
               False, "hostname mismatch", "-verify_hostname", "other.example.test")
        verify(work, "correct path at a time before issuance", "root-b.pem", "inter-b.pem",
               False, "not yet valid", *host, "-attime", "1")
    print("11/11 checks matched.")


if __name__ == "__main__":
    # Stable OpenSSL diagnostic strings for the checks above.
    os.environ["LC_ALL"] = "C"
    main()
