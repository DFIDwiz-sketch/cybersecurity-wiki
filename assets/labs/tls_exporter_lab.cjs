"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, readFileSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const tls = require("node:tls");

const label = "EXPORTER-Channel-Binding";
const labLabel = "EXPORTER-Wiki-Label-Control";
const context = Buffer.alloc(0);
const tls13 = { minVersion: "TLSv1.3", maxVersion: "TLSv1.3" };
const material = (sock, name = label) => sock.exportKeyingMaterial(32, name, context);

function connect(port, ca) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      ...tls13, host: "127.0.0.1", port, servername: "localhost", ca,
      rejectUnauthorized: true,
    });
    let observed;
    socket.once("secureConnect", () => {
      observed = {
        value: material(socket),
        otherLabel: material(socket, labLabel),
        protocol: socket.getProtocol(),
        reused: socket.isSessionReused(),
        authorized: socket.authorized,
      };
    });
    socket.once("error", reject);
    socket.once("end", () => resolve(observed));
    socket.setTimeout(4000, () => socket.destroy(new Error("TLS connection timed out")));
    socket.resume();
  });
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), "tls-exporter-"));
  let server;
  try {
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
      "-noenc", "-keyout", keyPath, "-out", certPath, "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost", "-days", "1",
    ], { stdio: "pipe", timeout: 4000 });
    const cert = readFileSync(certPath);
    const peers = [];
    server = tls.createServer({ ...tls13, cert, key: readFileSync(keyPath) }, socket => {
      peers.push(material(socket));
      socket.end();
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const first = await connect(server.address().port, cert);
    const second = await connect(server.address().port, cert);
    for (const [index, client] of [first, second].entries()) {
      assert.equal(client?.protocol, "TLSv1.3", "Expected TLS 1.3");
      assert.equal(client.authorized, true, "Expected successful certificate verification");
      assert.equal(client.reused, false, "Expected a full handshake");
      assert.equal(client.value.length, 32, "Expected a 32-byte binding");
      assert.ok(client.value.equals(peers[index]), "Same-connection endpoints should agree");
      assert.ok(!client.value.equals(client.otherLabel), "Different label should change the output");
    }
    assert.ok(!first.value.equals(second.value), "Separate connections should differ");
    console.log("TLS 1.3 certificate verification and two endpoint matches passed");
    console.log("Different-label and different-connection controls passed");
    console.log("Node " + process.versions.node + " / OpenSSL " + process.versions.openssl);
  } finally {
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
