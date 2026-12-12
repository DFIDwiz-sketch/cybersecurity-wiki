---
title: "Syslog Timestamp Evidence · Separate Message Time from Receipt"
description: "Interpret RFC 5424 timeQuality, preserve timestamps across relays, and test ten offline timeline cases."
category: dfir
tags: [Syslog, Logging, NTP, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/syslog-timestamp-evidence/
---

**Learning path** · [Syslog TCP framing]({{ '/wiki/syslog-tcp-framing-evidence/' | relative_url }}) → syslog timestamp evidence → [Incident timeline evidence]({{ '/wiki/incident-timeline-evidence/' | relative_url }}).

A syslog record can reach your search index minutes after its header time. A smaller difference can even be negative. To interpret either, identify who wrote each time, what that clock measured, and where the record waited. This matters when you decide which alert came first or whether a detection missed a late event.

## Identify the clock behind each field

**Originator** means the host or application that emits a message. A **relay** receives and forwards it. The **collector** receives it for processing and storage, which may occur elsewhere. RFC 5424 defines the message fields. Those fields are separate from timestamps added by each receiver or storage stage.

<figure>
  <img src="{{ '/assets/diagrams/syslog-time-evidence-en.svg' | relative_url }}" alt="The originator supplies the header timestamp and optional time quality. Relay and collector receipt are separately observed on their local clocks. The indexer can record another time for storage.">
  <figcaption>Save the original time and its provenance at each boundary. Gaps between these values include the effects of both clocks and processing.</figcaption>
</figure>

| Evidence | Meaning | Interpretation limit |
|---|---|---|
| RFC 5424 header `TIMESTAMP` | Time written into the message header, with numeric UTC offset or `Z`; `-` is NILVALUE | Formatting and precision are separate from clock accuracy. A valid header does not prove when the underlying action occurred. |
| `timeQuality` structured data | Optional claims from the originator about its clock | Keep absence, explicit warning, and a numeric claim separate. Corroborate important timing with independent clock evidence. |
| Relay or collector receipt | Time observed by that receiving component. For rsyslog, `timegenerated` (alias `timereceived`) refers to delivery into local reception buffers before subsequent processing. | Identify the actual receiver and the input path. Receipt is measured on the receiver's clock. The message may have waited upstream. |
| Index or storage time | Time defined by your storage platform for a storage stage | Confirm field mapping in the ingestion pipeline. A search UI's displayed event time can be a parsed or substituted field. |

RFC 5424 requires an uppercase `T`, uppercase `Z` if used, and excludes leap seconds. Fractional seconds, when present, have one to six digits. If the originator cannot obtain system time, it uses `-`. Older BSD-style timestamps described in informational RFC 3164 omit year and offset. A legacy relay may insert its own local timestamp when the received record lacks a valid one. Preserve the old header, and label where any assumed year or zone comes from. Around New Year or a daylight-saving transition, keep competing interpretations until corroborated.

## Read `timeQuality` and follow a normal example

- `tzKnown="1"` indicates that the originator knows its time zone, including when it chooses to emit UTC. `tzKnown="0"` indicates uncertainty.
- `isSynced="1"` claims synchronization to a reliable external time source. `isSynced="0"` says it is unsynchronized and must not be accompanied by `syncAccuracy`.
- `syncAccuracy` is a source-reported maximum clock error in microseconds between synchronization intervals. A message can claim synchronization without providing that number. Preserve the claim while leaving any numeric error margin unknown.

The following RFC 5424 record is fictional. The next two timestamps are metadata collected outside the message.

```text
<134>1 2026-12-08T08:20:00.120000+09:00 lab-a health - OK [timeQuality tzKnown="1" isSynced="1" syncAccuracy="50000"] check complete
```

1. The reported time normalizes to **December 7 at 23:20:00.120000 UTC**. If the clock claim is corroborated and used alone, the implied clock interval is 23:20:00.070–00.170 UTC. Add uncertainty for recording delay and timestamp resolution when those affect the question.
2. A relay records 23:20:00.400 UTC at receipt. Its clock value minus the reported value is **280 ms**. This difference can include source logging, queueing, transport and the clocks' offset. It does not isolate network transit time.
3. The index records 23:20:01.050 UTC. Compare this with a separately preserved collector receipt to investigate downstream delay. Two overlapping uncertainty intervals do not establish source event order. Disjoint intervals support order only to the extent that their bounds and the meaning of both timestamps are reliable.

## Detect and investigate unexpected timing

1. **Preserve source and stage.** Keep raw message bytes, original timestamp and offset, complete structured data, receiver identity, independent receipt and index timestamps, parser version and field mapping. Keep the connection identity separately from the message hostname. In rsyslog, check how your templates use `timereported` for the header and `timegenerated` for local receipt. Compare the same message at two points when testing transformation or replacement.
2. **Compare like with like.** Calculate collector-receipt minus parsed header time after normalization. Group by clock domain, sender class and transport path. Watch for sustained negative differences on one source, a shift across a device cohort, or a sudden rise in missing or malformed source times. Compare against a baseline. Check clock synchronization history, relay queues, retransmission or backfill, parser changes and configuration around the boundary.
3. **Separate misuse from operations.** A sender or transformation path can supply misleading times and disrupt time-window detections. TLS protects transport per hop. It does not verify the claimed event time or bind the header hostname to the originating application. Compare raw and normalized records and corroborate with independently timed logs and clock health. A negative difference alone cannot distinguish a clock error, parser problem or false claim.
4. **Keep corrections reproducible.** Store a derived field with the basis of correction and a confidence or uncertainty label. If you fall back to receipt, label it as a receipt-based estimate. Review detection windows for delayed logging and retest the mapping on a controlled pipeline before changing production.

## Offline lab · eight time records and two order comparisons

Download [review-syslog-time.py]({{ '/assets/labs/syslog-timestamp-evidence/review-syslog-time.py' | relative_url }}){: download="review-syslog-time.py"} into a training directory. Use Python 3.8+. The script consumes **synthetic fields already extracted from messages**, not raw syslog. It opens no connections and does not send or alter logs. Its demonstration syntax excludes the special `-00:00` form. The model treats numeric claims as bounds only for the exercise.

```sh
python3 review-syslog-time.py
```

| Cases | Expected result |
|---|---|
| `offset`, `nil` | Normalize the explicit offset or retain a missing source. The normal case gives +280,000 microseconds. |
| `legacy-header`, `too-many-fraction-digits` | Decline to normalize an unsupported or invalid input. A separate legacy parser needs documented assumptions. |
| `unsynced`, `contradictory-quality`, `no-accuracy` | Distinguish a warning, inconsistent claims and absence of a numeric bound. |
| `negative-delta` | Retain −150,000 microseconds for investigation. |
| `overlapping`, `disjoint` | The first interval's 00.070–00.170 overlaps the second interval centered at 00.140 but ends before the one centered at 00.240. Each example uses ±50 ms. |

Expect ten output lines and exit status zero. If it fails to start, check your directory and Python version. To test a failing control, change the expected offset result from `280_000` to `281_000` in a copy and look for the mismatch and nonzero exit. **Validation scope** · The synthetic cases and failure control ran on cloud Linux with Python 3.12. RFC requirements and rsyslog properties were reviewed in documentation.

## Knowledge check and completion

1. **Does six-digit precision prove microsecond accuracy?** No. Precision is the representation. Accuracy requires evidence about the clock and how the event was recorded.
2. **Can you infer that a legacy relay's inserted time came from the originator?** No. Identify the transformation and keep it distinct from the source.
3. **Two events have overlapping clock intervals. What would help order them?** An application sequence, request ID, shared capture point or corroborating logs with stronger timing evidence.

Complete the lab when you can explain all ten outcomes, label originator, receipt and storage times separately, and describe which evidence would narrow the uncertainty in a disputed ordering.

## Official references

Reviewed **2026-12-08**. RFC 5424 and RFC 5425 are March 2009 standards-track documents. RFC 3164 describes legacy behavior in August 2001. The rsyslog 8 documentation describes the current property semantics reviewed. Confirm your installed version and templates.

- [RFC 5424 · TIMESTAMP and timeQuality](https://www.rfc-editor.org/rfc/rfc5424.html#section-6.2.3)
- [RFC 5424 · timeQuality parameters](https://www.rfc-editor.org/rfc/rfc5424.html#section-7.1)
- [RFC 5425 · TLS transport limitations](https://www.rfc-editor.org/rfc/rfc5425.html#section-3)
- [RFC 3164 · timestamp insertion by a legacy relay](https://www.rfc-editor.org/rfc/rfc3164.html#section-4.3.2)
- [rsyslog 8 · message properties and receipt time](https://docs.rsyslog.com/doc/configuration/properties.html)

## Continue learning

[Syslog Structured Data Evidence]({{ '/wiki/syslog-structured-data-evidence/' | relative_url }}) explains how to trace a structured parameter from the received frame to the SIEM index.
