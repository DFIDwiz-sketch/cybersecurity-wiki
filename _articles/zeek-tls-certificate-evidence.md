---
title: "Zeek TLS Certificate Evidence · Join ssl.log and x509.log"
description: "Correlate a network connection, its TLS observations and certificate metadata, and practice nine offline cases for missing or misleading evidence."
category: network
tags: [Zeek, TLS, PKI, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/zeek-tls-certificate-evidence/
---

**Learning path** · [Zeek connection evidence]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) → TLS and certificate logs → [TLS handshake and endpoint evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }}). For missing handshake packets see [capture visibility]({{ '/wiki/capture-visibility/' | relative_url }}).

A passive sensor reports `server_name=reports.example` and `established=true`, but you see no certificate for the connection. Start with what the sensor could have observed. The negotiated TLS version, session resumption and capture coverage can all affect certificate visibility. Establishing a network or TLS session is also separate from a web application accepting a request.

## 1. Three logs, two joins

Zeek keeps the historical name `ssl.log` for its TLS analysis. **UID** is Zeek's connection identifier. Use it to connect TLS and transport evidence from the same sensor or logical dataset. A **fingerprint** represents the bytes of a certificate using a configured hash. In the Zeek 9.0.2 schema, use the ordered server `cert_chain_fps` vector to look up `x509.log` by `fingerprint`. The corresponding client vector is `client_cert_chain_fps`. Certificate fields depend on the loaded TLS file-analysis script and observable handshake data. Verify the log schema and hash policy before joining records from different deployments.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/zeek-tls-certificate-en.svg' | relative_url }}" alt="Join conn.log and ssl.log on UID. When the TLS log contains server certificate fingerprints, join them to x509.log by fingerprint. If the vector is absent, investigate visibility and other causes." width="420" height="370">
  <figcaption>Figure 1. A UID identifies the connection. A fingerprint identifies a certificate that can appear in many connections.</figcaption>
</figure>

| Record | Primary evidence | Interpretation limit |
| --- | --- | --- |
| `conn.log` | UID, endpoint tuple, transport state, bytes, `missed_bytes` | A capture gap can explain absent application evidence. Zero missed bytes cannot guarantee that the sensor saw the entire handshake. |
| `ssl.log` | UID, observed SNI, negotiated version and cipher when parsed, `resumed`, `established`, `last_alert` if seen | SNI is a client indication. `established` reflects the analyzer's view. Neither proves endpoint trust, HTTP success or application identity. |
| `x509.log` | Fingerprint, subject, issuer, validity and available extensions | Describes the parsed certificate. Zeek can deduplicate it, so the record may be older than the flow or shared by many connections. |
| Endpoint or authorized TLS terminator | Verified peer, local trust outcome, request and application audit | Confirm the connection hop and time. A backend TLS connection can present a different certificate. |

Some older Zeek examples show `ssl.cert_chain_fuids` linked to `x509.id`. Use those fields only for matching legacy schemas. A file ID cannot be compared directly with a certificate hash. If a log pipeline normalizes JSON, confirm that it preserves vector order, missing values and fingerprint representation.

## 2. Compare a normal TLS 1.2 observation with later requests

1. A fictional browser opens a TLS 1.2 connection to `reports.example` at 10:00 UTC. The passive sensor sees the start of the full handshake and parses the cleartext server certificate message. The transport and TLS records share UID `c01`. The first entry in the server vector is the leaf fingerprint. The sensor logs its certificate record.
2. At 10:01, a new full handshake `c02` uses the same leaf. The TLS row can point to the same fingerprint while no second X.509 record is emitted because of deduplication. Join across the retained certificate catalog for that collection scope. Do not require an exact timestamp match. In a cluster the retained row may have come from a different worker in the same deduplication domain.
3. Compare a passive TLS 1.3 observation `c03` without session keys. The analyzer can record hello data, but the TLS 1.3 certificate message, when sent, is encrypted after ServerHello. A resumed TLS 1.2 session may omit a new certificate exchange. The two reasons look similar in a report that shows only a blank field.

Encrypted Client Hello (ECH) can protect the inner server name. Treat visible SNI under ECH as possible outer-name evidence. For HTTP success, account use or the server identity the client actually verified, collect endpoint or authorized edge logs rather than treating TLS metadata as the answer.

## 3. Collect evidence and investigate a deviation

| What you see | What to check next |
| --- | --- |
| New certificate fingerprint or changed issuer | Compare approved rotations, service and proxy inventory, endpoint validation result and destination. Include leaf role and capture vantage. A rotation, different ingress or inspection proxy can explain the change. |
| A fingerprint is present but no catalog row matches | Check the retained X.509 time range, deduplication, hash policy, ingestion and scope. If the row cannot be recovered, keep the fingerprint as observed and label the certificate metadata unavailable. |
| TLS 1.2 is present, certificate evidence is missing, and there are capture gaps | Review both directions, capture start, `missed_bytes`, sensor drops and packet truncation. Check resumption and analyzer policy before diagnosing a handshake failure. |
| Certificate parses but `established=false` or an alert appears | Collect the alert direction from available packets or endpoint logs. Investigate trust chain, hostname, time validity and policy. If Zeek validation is enabled, its result uses the sensor's policy and trust roots. |

Preserve original records and, where authorized, the packet slice. Capture UTC time, site or sensor scope, capture interface, transport tuple, UID, TLS version, fingerprint and the applicable policy revision. Compare an unexplained change against endpoints, change records and application outcomes. Alert on a scoped deviation from an approved baseline that is corroborated across sources. A shared certificate, SNI or destination IP alone cannot identify malware, prove interception or show which operation took place.

## 4. Offline exercise and troubleshooting

Download [zeek-tls-certificate-lab.py]({{ '/assets/labs/zeek-tls-certificate-lab.py' | relative_url }}){: download="zeek-tls-certificate-lab.py"}. Run it with Python 3.8+ in your own training workspace. It includes fictional rows only and uses no network, capture files or packages. The `sensor` field represents collector enrichment. Real clusters may normalize this to a logical collection scope.

```bash
python3 zeek-tls-certificate-lab.py
```

Predict why `c02` joins an older certificate and why `c09` should stay unresolved despite a matching fingerprint from another view. `c08` joins a certificate even though Zeek's TLS session result is false. The final line should read `PASS 9/9 synthetic Zeek evidence joins`. If Python cannot open it, check your download directory. If you edit the rows and a check fails, compare source scope, UID, fingerprint and the expected `established` value separately.

**Validation scope.** The join and classifications ran on Python 3.12.16 with synthetic inputs. Field semantics were checked against Zeek 9.0.2 documentation. No Zeek installation, production collector, live TLS session or packet capture was exercised.

## 5. Check your understanding

1. **Two TLS records refer to one certificate row. Are they the same connection?** Compare UIDs within one collection scope. One certificate can be reused by distinct connections.
2. **Why can a TLS 1.3 row include SNI and omit the leaf?** A passive observer can see hello data, subject to ECH, while a certificate message is encrypted if it is sent.
3. **What does an X.509 join establish when `established=false`?** It identifies parsed certificate metadata linked to the TLS row. The observed negotiation outcome and any application action require independent evidence.

Completion means reproducing nine cases, naming the two join keys and distinguishing a missing catalog row from a certificate the passive sensor could not observe.

## Official references

Reviewed on 2026-12-08. Field descriptions apply to Zeek 9.0.2. The Zeek walkthrough includes older file-ID examples. TLS 1.3 was standardized in 2018 and ECH in March 2026.

- [Zeek · SSL::Info fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html)
- [Zeek · X509::Info, hashing and deduplication](https://docs.zeek.org/en/current/scripts/base/files/x509/main.zeek.html)
- [Zeek · x509.log walkthrough](https://docs.zeek.org/en/current/reference/logs/x509.html)
- [Zeek · Optional certificate validation policy](https://docs.zeek.org/en/current/scripts/policy/protocols/ssl/validate-certs.zeek.html)
- [RFC 8446 · TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc8446.html#section-2)
- [RFC 9849 · TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
