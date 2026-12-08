#!/usr/bin/env python3
"""Run TLS handshakes in memory with a fresh local test identity."""

from pathlib import Path
import shutil
import ssl
import subprocess
from tempfile import TemporaryDirectory

AES128 = "ECDHE-RSA-AES128-GCM-SHA256"
AES256 = "ECDHE-RSA-AES256-GCM-SHA384"
TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3


def contexts(cert, key, version, client_suites, server_suites):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=cert)
    for ctx, suites in ((client, client_suites), (server, server_suites)):
        ctx.minimum_version = ctx.maximum_version = version
        ctx.set_ciphers(suites)
    return client, server


def handshake(client_ctx, server_ctx, name):
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=name)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    peers = (("client", client, c_out, s_in), ("server", server, s_out, c_in))
    done = set()
    for _ in range(32):
        for side, peer, outbound, destination in peers:
            if side not in done:
                try:
                    peer.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLError as error:
                    return side, error.reason
                else:
                    done.add(side)
            data = outbound.read()
            if data:
                destination.write(data)
        if len(done) == len(peers):
            observed = (client.version(), client.cipher()[0])
            if observed != (server.version(), server.cipher()[0]):
                raise SystemExit("Endpoint observations disagree")
            return observed
    raise SystemExit("Handshake did not complete within the local pump limit")


def main():
    openssl = shutil.which("openssl")
    if not openssl or not ssl.HAS_TLSv1_3:
        raise SystemExit("Requires an OpenSSL executable and a Python ssl build with TLS 1.3")
    print(ssl.OPENSSL_VERSION)
    with TemporaryDirectory(prefix="tls-suite-lab-") as temp:
        cert = str(Path(temp) / "cert.pem")
        key = str(Path(temp) / "key.pem")
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
             "-days", "1", "-subj", "/CN=suite.example",
             "-addext", "subjectAltName=DNS:suite.example", "-out", cert, "-keyout", key],
            check=True, timeout=30, capture_output=True,
        )
        cases = (
            ("01 TLS 1.2 overlap", TLS12, AES128, AES128, "suite.example",
             lambda observed: observed == ("TLSv1.2", AES128)),
            ("02 TLS 1.2 no overlap", TLS12, AES128, AES256, "suite.example",
             lambda observed: observed == ("server", "NO_SHARED_CIPHER")),
            ("03 TLS 1.3 suites configured separately", TLS13, AES128, AES256, "suite.example",
             lambda observed: observed[0] == "TLSv1.3" and observed[1] in {
                 "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
             }),
            ("04 TLS 1.2 hostname mismatch", TLS12, AES128, AES128, "other.example",
             lambda observed: observed == ("client", "CERTIFICATE_VERIFY_FAILED")),
        )
        for label, version, c_suites, s_suites, name, matches in cases:
            result = handshake(*contexts(cert, key, version, c_suites, s_suites), name)
            if not matches(result):
                raise SystemExit(f"{label}: unexpected result {result}")
            print(f"{label}: {' / '.join(result)}")
    print("PASS 4/4 in-memory TLS cases")


if __name__ == "__main__":
    main()
