"""Observe TLS 1.3 certificate compression on loopback with OpenSSL 3.5."""
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time

TIMEOUT = 8


def wait_for_address(server):
    """Read the port assigned by the OS without making a readiness connection."""
    output = b""
    deadline = time.monotonic() + TIMEOUT
    with selectors.DefaultSelector() as selector:
        selector.register(server.stdout, selectors.EVENT_READ)
        while selector.select(max(0, deadline - time.monotonic())):
            chunk = os.read(server.stdout.fileno(), 4096)
            if not chunk:
                break
            output += chunk
            address = re.search(rb"^ACCEPT (127\.0\.0\.1:[0-9]+)\r?$", output, re.M)
            if address:
                return address[1].decode()
    raise RuntimeError(f"Server did not announce a loopback listener: {output.decode(errors='replace')}")


def probe(openssl, directory, server_options=(), client_options=()):
    with subprocess.Popen(
        [openssl, "s_server", "-accept", "127.0.0.1:0", "-cert", "server.crt",
         "-key", "server.key", "-tls1_3", "-www", "-naccept", "1", *server_options],
        cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as server:
        try:
            address = wait_for_address(server)
            return subprocess.run(
                [openssl, "s_client", "-connect", address, "-servername", "localhost",
                 "-verify_hostname", "localhost", "-verify_return_error",
                 "-CAfile", "server.crt", "-tls1_3", "-trace", "-ign_eof", *client_options],
                cwd=directory, input="GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=TIMEOUT,
            )
        finally:
            if server.poll() is None:
                server.kill()


def observe(label, result, expect_offer, expect_message):
    output = result.stdout
    offer = "extension_type=compress_certificate(27)" in output
    message = re.search(r"^\s*(Certificate|CompressedCertificate), Length=(\d+)$", output, re.M)
    verified = result.returncode == 0 and "Verification: OK" in output
    http = "HTTP/1.0 200 ok" in output
    message_name = message[1] if message else "unobserved"
    size = int(message[2]) if message else 0
    legacy_none = bool(re.search(r"^Compression: NONE$", output, re.M))
    print(f"{label}: offer={offer} message={message_name} body_bytes={size} "
          f"verified={verified} http_200={http} record_compression_none={legacy_none}", flush=True)
    if not (offer == expect_offer and message_name == expect_message and verified and http):
        raise RuntimeError(f"{label}: unexpected result. Check OpenSSL build, trace support, "
                           "certificate verification and loopback permissions.")
    return size


def main():
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("Install an OpenSSL 3.5 CLI with certificate compression and trace support.")
    version = subprocess.check_output([openssl, "version"], text=True, timeout=TIMEOUT)
    print(version.strip(), flush=True)
    with tempfile.TemporaryDirectory(prefix="tls-cert-comp-") as directory:
        subprocess.run(
            [openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
             "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", str(Path(directory) / "server.key"), "-out", "server.crt"],
            cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            check=True, timeout=TIMEOUT,
        )
        prepared = ("-cert_comp",)
        normal = probe(openssl, directory, prepared)
        compressed = observe("compression-prepared", normal, True, "CompressedCertificate")
        no_send = probe(openssl, directory, (*prepared, "-no_tx_cert_comp"))
        plain = observe("sender-disabled", no_send, True, "Certificate")
        no_receive = probe(openssl, directory, prepared, ("-no_rx_cert_comp",))
        plain_no_offer = observe("receiver-disabled", no_receive, False, "Certificate")
        algorithm = re.search(r"Compression type=(.+)", normal.stdout)
        declared = re.search(r"Uncompressed length=(\d+)", normal.stdout)
        if not algorithm or not declared or int(declared[1]) != plain or plain != plain_no_offer:
            raise RuntimeError("Check trace fields and make sure all three runs used the same certificate.")
        print(f"algorithm={algorithm[1]} declared_plain_bytes={declared[1]} "
              f"body_bytes_saved={plain - compressed}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error
