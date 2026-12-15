---
title: "Syslog Structured Data · Find Where Fields Were Lost"
description: "Read RFC 5424 structured elements, follow them through a relay and SIEM, and test ten fictional messages offline."
category: dfir
tags: [Syslog, Audit Logs, Log Collection, Detection Engineering, DFIR, Blue Team]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/syslog-structured-data-evidence/
---

A SIEM rule expects an action field, but the indexed event has no value. Before changing the rule, determine whether the sender omitted the field, put it in the message body, or sent something the collector parsed and then discarded. This chapter starts after the collector has a complete message frame.

[Previous · TCP syslog framing]({{ '/wiki/syslog-tcp-framing-evidence/' | relative_url }}) · [Next · Syslog timestamps and receipt time]({{ '/wiki/syslog-timestamp-evidence/' | relative_url }})

## 1. Locate the structured field

RFC 5424 defines a header followed by a required STRUCTURED-DATA field and an optional message body (MSG). The header describes the reported timestamp, host, application, process and message type, alongside priority and version. The structured field carries machine-readable values without forcing collectors to infer them from prose. Its elements use square brackets. An element has an identifier (SD-ID) and zero or more named, quoted parameters. A dash is the explicit **NILVALUE** when there are no elements.

| Part or condition | Example | What to preserve |
| --- | --- | --- |
| Explicit empty field | `-` | The producer supplied no elements. Keep this distinct from a field missing in an export. |
| Element identifier | `timeQuality` or `audit@32473` | Preserve case, the full ID and any enterprise suffix when mapping fields. `32473` is reserved for documentation. |
| Quoted parameter | `action="accept"` | Preserve the decoded value and the original bytes where feasible. The producer's schema defines the meaning. |
| Repeated parameter name | `label="one" label="two"` | RFC 5424 permits repeated parameters within an element. Preserve multiplicity until the schema defines the intended interpretation. |
| Repeated element ID | `[audit@32473][audit@32473]` | RFC 5424 forbids this inside one message. Record a parsing or validation problem. |

<figure>
  <img src="{{ '/assets/diagrams/syslog-structured-data-en.svg' | relative_url }}" alt="Compare the received message frame with the parsed SD-ID and parameters, then compare those parsed values with the indexed fields and schema.">
  <figcaption>Find the first checkpoint where the value changes or disappears. <a href="{{ '/assets/diagrams/syslog-structured-data-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal message through the pipeline

This fictional sender sends two structured elements and a short body. The receiving pipeline has a mapping from the full `audit@32473` namespace and `action` parameter to its local normalized action field. Both the example namespace and the mapping are for training.

```text
<134>1 2026-12-12T10:14:00Z edge-01 demo 37 CHECK [timeQuality tzKnown="1"][audit@32473 action="accept"] accepted
```

1. The receiver completes one frame. It keeps the original syslog message where permitted and records the receipt time, peer, listener and input format separately.
2. The RFC 5424 parser consumes the two consecutive bracketed elements. The space after the second closing bracket separates MSG. The text `accepted` is the body. A parser can retain both the full identifier and each parameter rather than flattening every `action` to the same field.
3. The normalizer looks up the agreed sender schema and stores the action. The detection rule uses the normalized field with the agreed schema and types. Review the output of each boundary if the value disappears.

The `timeQuality` element conveys the sender's description of its clock conditions. This example's `tzKnown` parameter addresses whether timezone information is known. It does not measure actual clock skew. A recorded TLS peer identifies the other endpoint of that hop under its trust policy. RFC 5425 distinguishes that peer's authenticated identity from the payload HOSTNAME, which can refer to an upstream system.

## 3. Recognize boundary and escaping errors

Two elements must be adjacent, as in `[one][two]`. In `[one] [two]`, standard parsing takes the space as the start of the body. Only the first element belongs to STRUCTURED-DATA, even when the second looks structurally valid. A space immediately after an opening bracket instead leaves no valid element identifier.

Inside a quoted parameter, a quotation mark, backslash and closing bracket are escaped with a backslash. A value containing a right bracket can appear as `note="A\]B"` and is read as `A]B`. An unrecognized backslash sequence such as `\q` is preserved literally by the RFC 5424 receiver rule. Be careful when inspecting output layers that escape the backslash again, such as JSON. Duplicate SD-IDs are invalid, but repeated parameters are permitted. A dictionary with one value per key can silently discard one of those values.

These errors can arise from serializer upgrades, relay templates or lossy parsers. They can also matter when a producer is untrusted and sends misleading values. A free-text body that resembles an SD element can be misclassified if a receiver scans for brackets without first locating the field boundary. Treat structured values as producer claims until their semantics and provenance have been verified.

## 4. Investigate data loss and preserve evidence

| Compare | If it differs | Next check |
| --- | --- | --- |
| Sender output or trustworthy ingress copy vs. receiver's framed record | The message was changed, fragmented or truncated before parsing. | Review framing settings and maximum lengths at both hops. Align using a unique fixture or reliable correlation metadata. |
| Receiver record vs. parsed output | The value may be in MSG, or the collector may have dropped malformed data. | Check element boundaries, escaping, duplicate identifiers and parser choice. A standard collector may ignore malformed elements. A relay's forwarding requirement for malformed structured data is to leave it unaltered. |
| Parsed output vs. normalized or indexed fields | A mapping, collision, type conversion or ingestion rule may have changed it. | Check the full SD-ID and parameter, retained arrays or duplicate behavior, and the parser and schema versions active at the relevant time. Clear the boundary before changing the detection rule. |
| Indexed event vs. alert | The rule may have evaluated a different field, type or time window. | Inspect rule inputs, filters and time range. Check whether the necessary event and key values were available during evaluation. |

Start with an authorized synthetic canary sent through a staging pipeline. Keep a redacted or access-controlled copy of the received record, the parsed structured data and the final representation. Mark the stage and clock for each capture. In rsyslog, the documented `rawmsg` property is the message as stored by rsyslog, and `structured-data` represents its parsed RFC 5424 field. Confirm the installed version, input, parser and template before treating either as authoritative. A stored message property is not necessarily a byte-for-byte network capture. Use product or input diagnostics and an independently captured copy when byte-level preservation matters.

Track sudden shifts in NILVALUE, parse failures, unseen enterprise IDs and missing required parameters by producer, parser version and listener. A change in one pipeline stage during rollout supports a collection hypothesis. A single unexpected value does not establish compromise. Preserve the relevant original material, roll back or correct the faulty stage with the owner, replay authorized retained samples and re-evaluate any alerts affected by the gap.

## 5. Offline defensive exercise

Use a workstation or sandbox you own. The [Python lab file]({{ '/assets/labs/review-syslog-structured-data.py' | relative_url }}){: download="review-syslog-structured-data.py" } needs Python 3.10+ and the standard library. It checks ten fictional, already-framed version 1 records. It takes no network input and does not run a listener. The parser assumes decoded UTF-8 test strings and simplified known headers. It is intended for this exercise and does not validate the full header, framing, arbitrary MSG encodings or enterprise schemas.

```bash
python3 review-syslog-structured-data.py
```

Cloud execution with Python 3.12.16 returned `10/10 fictional messages matched.` Look for `PASS adjacent elements`, `PASS space starts MSG`, `PASS repeated names` and `PASS duplicate SD-ID`. In a copy, insert one space at the bracket boundary in the fixture named `adjacent elements`, keeping the expected result intact. That case should fail and the script should exit 1. Restore the original and verify all passes. If you cannot reproduce the change, check whether the editor altered quote marks or backslashes and confirm that you ran the edited file. Live collector and relay behavior was reviewed from the standards and product docs.

## 6. Check your understanding

1. **The raw message shows a parameter inside a second bracket group, separated by a space. Where should you look?** In MSG. Inspect the sender or relay that inserted the extra space before changing the field extractor.
2. **An input has an explicit dash and a second input has a missing SIEM field. Do they mean the same thing?** The dash describes the producer's structured field. For the missing SIEM field, compare receiver, parser and index representations before assigning a cause.
3. **Why keep two values for one name?** RFC 5424 permits repetition. Overwriting one value changes the evidence. Check the producer schema for semantics.
4. **Does a verified TLS peer prove the named device emitted the message?** It authenticates the applicable transport peer for that hop. Corroborate payload origin across any relays.

**Completion criterion.** Pass ten fixtures, reproduce the deliberate boundary failure, and describe which record you would collect first for each of raw input, parser and index discrepancies.

## Official references

Reviewed 2026-12-12. RFC 5424 and RFC 5425 are from March 2009. RFC 5612 is from August 2009. The rsyslog references describe upstream properties available in the reviewed documentation. Confirm your deployed version before using them as collection requirements.

- [RFC 5424 · Message layout, structured data and escaping, sections 6 and 6.3](https://www.rfc-editor.org/rfc/rfc5424.html#section-6.3)
- [RFC 5425 · TLS transport and peer identity, section 3](https://www.rfc-editor.org/rfc/rfc5425.html#section-3)
- [RFC 5612 · Enterprise number reserved for examples](https://www.rfc-editor.org/rfc/rfc5612.html)
- [rsyslog · rawmsg](https://docs.rsyslog.com/doc/reference/properties/message-rawmsg.html)
- [rsyslog · structured-data](https://docs.rsyslog.com/doc/reference/properties/message-structured-data.html)

[Check whether the forwarding queue delivered the missing record]({{ '/wiki/rsyslog-queue-delivery-evidence/' | relative_url }})
