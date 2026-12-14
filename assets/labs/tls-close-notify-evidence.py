#!/usr/bin/env python3
"""Exercise real TLS 1.3 closure with memory BIOs and synthetic body lengths."""

from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory


class Peer:
    def __init__(self, context: ssl.SSLContext, *, server: bool):
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(
            self.incoming,
            self.outgoing,
            server_side=server,
            server_hostname=None if server else "localhost",
        )

    def deliver_to(self, other: "Peer") -> None:
        if self.outgoing.pending:
            other.incoming.write(self.outgoing.read())


def handshake(client: Peer, server: Peer) -> None:
    completed = set()
    for _ in range(16):
        for peer, other in ((client, server), (server, client)):
            if peer not in completed:
                try:
                    peer.tls.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    completed.add(peer)
            peer.deliver_to(other)
        if len(completed) == 2:
            if client.tls.version() != "TLSv1.3":
                raise RuntimeError("TLS 1.3 was not negotiated")
            return
    raise RuntimeError("TLS handshake stalled")


def observe(server_context, client_context, body, send_notify):
    server = Peer(server_context, server=True)
    client = Peer(client_context, server=False)
    handshake(client, server)
    server.tls.write(body)
    server.deliver_to(client)
    if send_notify:
        try:
            server.tls.unwrap()
        except ssl.SSLWantReadError:
            # The write direction has sent its alert and waits for the peer.
            pass
        server.deliver_to(client)
    client.incoming.write_eof()
    received = bytearray()
    try:
        while data := client.tls.read(1024):
            received.extend(data)
    except ssl.SSLEOFError:
        return bytes(received), "unexpected-eof"
    except ssl.SSLZeroReturnError:
        pass  # Some API paths report authenticated shutdown as an exception.
    return bytes(received), "clean-eof"


def complete(received, boundary, declared_length):
    # Model one response with a body. This is not an HTTP parser.
    if declared_length is not None:
        return len(received) == declared_length
    return boundary == "clean-eof"


def main():
    with TemporaryDirectory(prefix="tls-close-lab-") as directory:
        cert, key = (Path(directory) / name for name in ("cert.pem", "key.pem"))
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                 "-days", "1", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", str(key), "-out", str(cert)],
                check=True, capture_output=True, timeout=30,
            )
        except FileNotFoundError:
            raise SystemExit("Install OpenSSL 3.x and put the openssl CLI on PATH.")
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        client = ssl.create_default_context(cafile=str(cert))
        for context in (server, client):
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3

        cases = (
            ("clean and complete", b"hello", True, 5, ("clean-eof", True)),
            ("clean but short", b"hel", True, 5, ("clean-eof", False)),
            ("missing alert, fixed length met", b"hello", False, 5, ("unexpected-eof", True)),
            ("missing alert, fixed length short", b"hel", False, 5, ("unexpected-eof", False)),
            ("missing alert, close-delimited", b"hello", False, None, ("unexpected-eof", False)),
            ("clean close-delimited", b"hello", True, None, ("clean-eof", True)),
        )
        print(ssl.OPENSSL_VERSION)
        for name, body, send_notify, length, expected in cases:
            received, boundary = observe(server, client, body, send_notify)
            actual = (boundary, complete(received, boundary, length))
            if received != body or actual != expected:
                raise SystemExit(f"FAIL {name}: {actual!r}, bytes={received!r}")
            print(f"PASS {name}: {boundary}, message_complete={actual[1]}")


if __name__ == "__main__":
    main()
