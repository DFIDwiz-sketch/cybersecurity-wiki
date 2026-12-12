---
title: "DKIM Body Hash Evidence · Follow the Bytes Through Forwarding"
description: "Recompute a DKIM body hash, distinguish harmless whitespace from a changed body, and identify what a match can support."
category: network
tags: [DKIM, SMTP, Email Security, Canonicalization, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/dkim-body-hash-evidence/
---

A receiver reports a DKIM body hash mismatch after a mailing list forwarded a message. The message still looks familiar on screen. DKIM operates on message bytes under specific rules, so a visible rendering is a poor substitute for the raw message. This chapter follows the body comparison. [Email sender authentication]({{ '/wiki/mail-auth-evidence/' | relative_url }})

## 1. Separate the body hash from the signature

**Canonicalization** is a deterministic transformation that makes certain representational differences equivalent. DKIM's `c=` lists the header mode first and the body mode second. Thus `c=relaxed/simple` uses the simple body rules. With no `c=`, both default to simple. CRLF is the two-byte carriage-return and line-feed sequence used for Internet mail line endings.

| Item | What it means | Evidence boundary |
|---|---|---|
| Simple body mode | Retain body bytes apart from terminal empty lines. End nonempty data with CRLF. An empty body hashes as one CRLF. | Changes to spaces inside a line remain visible in the hash. |
| Relaxed body mode | Remove trailing spaces and tabs on each line, reduce other runs of spaces/tabs to one space, then remove terminal empty lines. End a nonempty result with CRLF. | Blank or whitespace-only trailing lines can disappear. New words, banners and MIME encodings can still change the hash. An empty result hashes as zero bytes. |
| `bh=` and optional `l=` | Base64 of the body digest. If present, `l=` limits counting to that many octets after canonicalization. | A hash match with a length limit shorter than the body leaves a suffix outside coverage. With no limit, hash the entire canonical body. |
| `b=`, `h=`, `d=`, `s=` | Signature, selected header names, signing domain and key selector. | A full verifier checks the body hash and the signature using the signer's DNS key. A body hash match alone establishes no signer identity. |

The body begins after the separator between headers and body. Work on the MIME-encoded bytes after that boundary. Do not decode quoted-printable, render HTML or rewrite line endings before verification. SMTP framing such as dot-stuffing is not part of the stored message body that DKIM hashes.

## 2. Follow a normal comparison and a forwarding change

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dkim-body-hash-evidence.svg' | relative_url }}" width="360" height="328" alt="Read the raw message body, apply the body canonicalization mode, apply the optional byte limit after canonicalization, then hash and compare with bh. Verify the header signature separately.">
  <figcaption>A matching body digest is one input to full DKIM verification.</figcaption>
</figure>

A fictional sender hashes `Report ready` plus CRLF in relaxed mode. The receiver's raw copy contains a run of space and tab between the words and an extra blank line at the end. Relaxed canonicalization produces the original bytes, so the body hash matches. Simple mode preserves the changed internal spacing and produces a different digest against the same reference. If a list adds a text footer, the full relaxed body also changes. At the receiving gateway, this could be a routine transformation. The mismatch does not identify who changed the bytes or whether the transformation was malicious.

## 3. Collect and interpret the evidence

1. **Preserve the original view.** Obtain the raw message from a trusted receiving gateway or approved export and record collection point, queue ID or equivalent, time and message identifiers. Preserve its bytes and document whether any export tool normalized line endings. Compare copies before and after the forwarding hop when available. Message-ID alone is not a unique forensic join key.
2. **Scope the specific signature.** A message can carry multiple signatures. Record `d=`, `s=`, `a=`, `c=`, `h=`, optional `l=`, and the result from a trusted receiving service. Trust `Authentication-Results` only within a validated boundary. A header copied from the sender is not receiving evidence. If the digest matches, separately investigate signed header changes or key lookup and verification failures. A key available today might differ from the key available when the message was received. Use historical resolver, gateway or key-deployment records when available.
3. **Correlate and respond.** Look for a repeated transition from matching to mismatching at one gateway, list or template version. Compare a known benign control message, forwarding rules and gateway queue records. Unexplained changes may warrant investigation because a signature can protect only its covered bytes. A valid signature can also come from an authorized sender that sends harmful content or from a lookalike domain. Evaluate alignment, content and delivery evidence separately. Coordinate restoration of the correct signing order or forwarding behavior with the mail owner. Review [ARC and forwarding]({{ '/wiki/arc-forwarding-evidence/' | relative_url }}) for per-hop evidence.

RFC 8301 replaced older RSA-SHA1 and short-key provisions with stricter requirements. For RSA signing it requires at least 1024 bits and recommends at least 2048. RFC 8463 specifies Ed25519-SHA256. Sender and receiver support should be checked separately. For example, Gmail's published sender guidance recommends 2048-bit DKIM keys where supported.

## 4. Offline practice · Seven body hash checks

Download <a href="{{ '/assets/labs/dkim-body-hash-evidence/body-hashes.json' | relative_url }}" download>body-hashes.json</a> on an authorized Python 3 system. The ASCII bodies and reference digests are fictional. In JSON, `\r\n` represents CRLF and `\t` represents a tab once the file is parsed. The code compares SHA-256 body hashes. It does not parse full messages, resolve DNS or verify `b=`. Do not submit messages containing sensitive data to online checkers.

Save the code as `review_body.py` beside the JSON file and run `python3 review_body.py body-hashes.json`.

```python
import base64
import hashlib
import json
import re
import sys


def canonicalize(body, mode):
    if mode not in {"simple", "relaxed"}:
        raise ValueError("unknown body mode")
    if re.search(rb"\r(?!\n)|(?<!\r)\n", body):
        raise ValueError("expected CRLF line endings")
    lines = body.split(b"\r\n")
    if mode == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", line.rstrip(b" \t"))
                 for line in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    if lines:
        return b"\r\n".join(lines) + b"\r\n"
    return b"\r\n" if mode == "simple" else b""


def compare(row):
    body = canonicalize(row["body"].encode("ascii"), row["mode"])
    limit = row["length"]
    if limit is not None and (type(limit) is not int or not 0 <= limit <= len(body)):
        raise ValueError("invalid body length")
    covered = body if limit is None else body[:limit]
    digest = base64.b64encode(hashlib.sha256(covered).digest()).decode("ascii")
    if digest != row["bh"]:
        return "body-hash-mismatch"
    if len(covered) < len(body):
        return "body-hash-match-prefix-only"
    return "body-hash-match"


with open(sys.argv[1], encoding="utf-8") as file:
    results = [(row["case"], compare(row)) for row in json.load(file)]
for name, result in results:
    print(name, result)
```

| Case | Expected result | Reason |
|---|---|---|
| relaxed-space | Match | Spaces and tabs collapse and terminal blanks disappear. |
| simple-space | Mismatch | The internal whitespace remains. |
| forward-footer | Mismatch | A full body digest includes the added footer. |
| relaxed-empty | Match | The normalized input is empty. |
| simple-empty | Match | The normalized input is one CRLF. |
| limited-coverage | Match prefix only | The last line lies outside the fictional 14-octet limit. |
| simple-extra-blank | Match | Terminal empty lines do not change simple canonical output. |

If both empty cases use the same hash, check the two empty-body rules. For a negative control, change the first body's CRLF escape to a bare line-feed escape in a copy of the JSON. The script should reject it before emitting labels. The fixture and control were executed offline. Gateway and DNS behavior were reviewed against the references.

## 5. Check your understanding

1. **A relaxed body hash matches after forwarding. Did all message bytes stay identical?** The canonicalized covered body bytes hash to the same value. Relaxed rules can ignore formatting differences, and a length limit can exclude trailing data.
2. **The body matches and the receiver still reports DKIM failure. What next?** Inspect the selected signature, signed headers, DNS key and verifier reason without changing the raw evidence.
3. **A footer changes the hash. Is the message necessarily malicious?** Determine the first observed change and whether it matches approved forwarding behavior before judging intent.

Finish when you can reproduce all seven checks and the invalid-line-ending rejection, and can explain why a body hash match cannot substitute for the receiver's DKIM result.

## Official references

Reviewed December 3, 2026. Dates indicate the standards' publication or the start of the provider guidance.

- DKIM signature format, body modes and length limits, September 2011. [RFC 6376 §§3.4–3.5, 5.3, 8.2](https://www.rfc-editor.org/rfc/rfc6376.html)
- Algorithm and key-size updates, January and September 2018. [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html)
- Receiver authentication results and trust boundaries, May 2019. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
- Personal Gmail sender guidelines effective from February 2024, reviewed as published. [Google sender guidance](https://support.google.com/mail/answer/81126?hl=en-GB)

## Check which public key the receiver used

[DKIM selector rotation]({{ '/wiki/dkim-selector-rotation-evidence/' | relative_url }})
