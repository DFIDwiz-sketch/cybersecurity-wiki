#!/usr/bin/env python3
"""Offline join exercise with synthetic Zeek 9-style log fields."""

# "sensor" is collector enrichment. Times and fingerprints are fixtures.
FP_SHARED = "a1" * 32
FP_OTHER = "b2" * 32
FP_NOT_RETAINED = "c3" * 32

CONNECTIONS = [
    {"sensor": "lab-edge", "uid": key, "missed_bytes": missed}
    for key, missed in (
        ("c01", 0), ("c02", 0), ("c03", 0), ("c04", 0),
        ("c05", 0), ("c06", 1440), ("c07", 0), ("c08", 0), ("c09", 0),
    )
]

TLS = [
    {"sensor": "lab-edge", "uid": "c01", "ts": 100.0,
     "version": "TLSv12", "established": True, "cert_chain_fps": [FP_SHARED]},
    {"sensor": "lab-edge", "uid": "c02", "ts": 160.0,
     "version": "TLSv12", "established": True, "cert_chain_fps": [FP_SHARED]},
    {"sensor": "lab-edge", "uid": "c03", "ts": 170.0,
     "version": "TLSv13", "established": True, "server_name": "reports.example"},
    {"sensor": "lab-edge", "uid": "c04", "ts": 175.0,
     "version": "TLSv12", "established": True, "resumed": True},
    {"sensor": "lab-edge", "uid": "c05", "ts": 180.0,
     "version": "TLSv12", "established": True, "cert_chain_fps": [FP_NOT_RETAINED]},
    {"sensor": "lab-edge", "uid": "c06", "ts": 185.0,
     "version": "TLSv12", "established": False},
    {"sensor": "lab-edge", "uid": "c08", "ts": 190.0,
     "version": "TLSv12", "established": False, "last_alert": "unknown_ca",
     "cert_chain_fps": [FP_SHARED]},
    {"sensor": "lab-edge", "uid": "c09", "ts": 195.0,
     "version": "TLSv12", "established": True, "cert_chain_fps": [FP_OTHER]},
]

CERTIFICATES = [
    {"sensor": "lab-edge", "ts": 101.0, "fingerprint": FP_SHARED},
    {"sensor": "other-view", "ts": 195.0, "fingerprint": FP_OTHER},
]


def classify(conn, tls, certificates):
    if tls is None:
        return "no_tls_record"
    chain = tls.get("cert_chain_fps") or []
    if chain:
        key = (tls["sensor"], chain[0])
        return "fingerprint_joined" if key in certificates else "metadata_not_found_in_scope"
    if tls.get("version") == "TLSv13":
        return "certificate_encrypted_if_sent"
    if tls.get("resumed"):
        return "resumption_may_omit_certificate"
    if conn.get("missed_bytes", 0) > 0:
        return "capture_gap_check"
    return "unresolved_missing_fingerprint"


def main():
    tls_index = {(row["sensor"], row["uid"]): row for row in TLS}
    cert_index = {(row["sensor"], row["fingerprint"]) for row in CERTIFICATES}
    expected = (
        ("fingerprint_joined", True), ("fingerprint_joined", True),
        ("certificate_encrypted_if_sent", True), ("resumption_may_omit_certificate", True),
        ("metadata_not_found_in_scope", True), ("capture_gap_check", False),
        ("no_tls_record", None), ("fingerprint_joined", False),
        ("metadata_not_found_in_scope", True),
    )
    for conn, target in zip(CONNECTIONS, expected):
        uid = conn["uid"]
        tls = tls_index.get((conn["sensor"], uid))
        result = (classify(conn, tls, cert_index), tls.get("established") if tls else None)
        if result != target:
            raise SystemExit(f"{uid}: expected {target}, got {result}")
        print(f"{uid} {result[0]:<32} established={result[1]}")
    print(f"PASS {len(expected)}/{len(expected)} synthetic Zeek evidence joins")


if __name__ == "__main__":
    main()
