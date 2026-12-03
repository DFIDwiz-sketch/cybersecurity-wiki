"""Test SMTP TLS timing and certificate checks using only IPv4 loopback."""

from contextlib import contextmanager
from pathlib import Path
import shutil
import smtplib
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading


class SubmissionHandler(socketserver.BaseRequestHandler):
    def write_reply(self, reply):
        self.connection.sendall(reply)

    def upgrade(self):
        self.connection = self.server.tls.wrap_socket(self.connection, server_side=True)
        self.encrypted = True

    def handle(self):
        self.connection = self.request
        self.connection.settimeout(2)
        self.encrypted = False
        try:
            if self.server.mode == "implicit":
                self.upgrade()
            self.write_reply(b"220 localhost lab ready\r\n")
            while True:
                # Read one line before changing the TLS layer.
                with self.connection.makefile("rb", buffering=0) as stream:
                    line = stream.readline(512)
                if not line:
                    break
                verb = line.split(maxsplit=1)[0].upper()
                if verb == b"EHLO":
                    if self.encrypted:
                        self.write_reply(b"250-localhost\r\n250 AUTH PLAIN\r\n")
                    elif self.server.mode == "starttls":
                        self.write_reply(b"250-localhost\r\n250 STARTTLS\r\n")
                    else:
                        self.write_reply(b"250 localhost\r\n")
                elif verb == b"STARTTLS" and self.server.mode == "starttls" and not self.encrypted:
                    self.write_reply(b"220 Ready for TLS\r\n")
                    self.upgrade()
                elif verb == b"QUIT":
                    self.write_reply(b"221 closing\r\n")
                    break
                else:
                    self.write_reply(b"502 lab does not accept AUTH or mail\r\n")
        except OSError:
            # Negative controls intentionally abort TLS or close the socket.
            pass
        finally:
            self.connection.close()


class LoopbackServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextmanager
def endpoint(mode, tls):
    with LoopbackServer(("127.0.0.1", 0), SubmissionHandler) as server:
        server.mode = mode
        server.tls = tls
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def expect_error(label, errors, test):
    try:
        test()
    except errors as error:
        print(f"PASS {label}: {type(error).__name__}")
        return
    raise RuntimeError(f"{label}: expected connection or verification failure")


def implicit(port, tls, host="localhost"):
    with smtplib.SMTP_SSL(host, port, local_hostname="localhost", timeout=1, context=tls) as client:
        require(client.ehlo()[0] == 250, "TLS EHLO failed")
        require(client.has_extn("auth"), "expected synthetic AUTH advertisement")
        require(not client.has_extn("starttls"), "TLS already negotiated")


def explicit(port, tls):
    with smtplib.SMTP("localhost", port, local_hostname="localhost", timeout=1) as client:
        require(client.ehlo()[0] == 250, "initial EHLO failed")
        require(client.has_extn("starttls"), "expected STARTTLS advertisement")
        require(not client.has_extn("auth"), "AUTH must be absent in this pre-TLS fixture")
        require(client.starttls(context=tls)[0] == 220, "STARTTLS did not upgrade")
        require(not client.esmtp_features, "expected old EHLO capabilities to be discarded")
        require(client.ehlo()[0] == 250, "post-TLS EHLO failed")
        require(client.has_extn("auth"), "expected synthetic AUTH advertisement after TLS")


def require_starttls_without_offer(port, tls):
    with smtplib.SMTP("localhost", port, local_hostname="localhost", timeout=1) as client:
        client.starttls(context=tls)


def read_plain_greeting(port):
    with socket.create_connection(("127.0.0.1", port), timeout=0.6) as client:
        client.recv(1)


def main():
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit("OpenSSL is required for the disposable localhost certificate.")
    print(f"Python TLS backend: {ssl.OPENSSL_VERSION}")
    with tempfile.TemporaryDirectory(prefix="smtp-tls-") as tmp:
        cert = Path(tmp) / "cert.pem"
        key = Path(tmp) / "key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-days", "1", "-subj", "/CN=localhost", "-addext",
            "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert),
        ], check=True, capture_output=True, timeout=8)

        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(cert, key)
        client_tls = ssl.create_default_context(cafile=str(cert))
        untrusted_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        with endpoint("starttls", server_tls) as port:
            explicit(port, client_tls)
            print("PASS STARTTLS: pre-TLS capabilities reset; post-TLS EHLO observed")
            expect_error("implicit TLS sent to a plaintext greeting", ssl.SSLError,
                         lambda: implicit(port, client_tls))
        with endpoint("implicit", server_tls) as port:
            implicit(port, client_tls)
            print("PASS implicit TLS: SMTP greeting and EHLO after TLS")
            expect_error("untrusted certificate", ssl.SSLCertVerificationError,
                         lambda: implicit(port, untrusted_tls))
            expect_error("hostname mismatch", ssl.SSLCertVerificationError,
                         lambda: implicit(port, client_tls, host="127.0.0.1"))
            expect_error("plaintext client waits for TLS-first greeting", TimeoutError,
                         lambda: read_plain_greeting(port))
        with endpoint("no-starttls", server_tls) as port:
            expect_error("required STARTTLS is absent", smtplib.SMTPNotSupportedError,
                         lambda: require_starttls_without_offer(port, client_tls))
        print("7 controls passed.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr.decode(errors="replace").strip()) from error
