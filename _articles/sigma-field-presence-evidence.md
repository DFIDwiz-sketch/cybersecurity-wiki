---
title: "Sigma Field Presence · Trace Missing, Null and Empty Values"
description: "Separate a missing event from a missing or empty field, and use an executable SQLite lab to test field-presence assumptions."
category: blue-team
tags: [Sigma, Detection Engineering, SIEM, Windows Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/sigma-field-presence-evidence/
---

A process-creation rule checks the command line. After a collector update its match count drops. The process events may still be arriving while the parser drops, renames or empties the field. Compare the same event at the producer, ingestion pipeline and search layer before changing the rule.

## 1. Separate the observation from its representation

A **log source** is the population of events a rule evaluates. A **mapping** identifies which field on the target platform implements a Sigma field. A **backend** translates a Sigma detection into a platform query. Each step can affect what the query sees. Sigma's `|exists` modifier tests field presence. When the field exists, a null or empty value can satisfy that presence test under the specification. Special-value comparisons with `null` or the empty string `''` depend on the target SIEM. An absent event cannot match any selection on its fields.

| Observed representation | Meaning at this stage | Follow-up |
|---|---|---|
| No event in the index | There is no row to evaluate in this search | Check source generation, collection, time window and permissions |
| Field omitted | The row lacks the key in this representation | Compare the raw named field and mapped target |
| Explicit JSON `null` | The key is present but its value is null | Check whether the index or query preserves that distinction |
| Empty string `""` | The key holds a zero-length string | Check source policy and any blank-to-null conversion |
| Nonempty text, including `"null"` | A string is present | Check type, content and normalization. The string `"null"` is not a null value. |

## 2. Follow a normal event through the pipeline

![The producer emits a raw event. The parser maps the field before indexing. Compare the same record at both stages, then test which rows the translated query matches.]({{ '/assets/diagrams/sigma-field-presence-evidence.svg' | relative_url }})

*The field can change while the event remains present.*

In the fictional exercise, a Windows Security Event 4688 is present, and its command-line field contains the benign command `example-viewer.exe sample.txt`. The parser preserves it under `CommandLine`. A rule scoped to these events can check whether that field is present, then separately test its content. For real Event 4688, verify that successful process creation auditing is enabled and that the observed event version has a command-line field. Microsoft's Event 4688 reference documents command-line fields in versions 1 and 2. The field is empty by default unless the separate command-line policy is enabled. That policy can record arguments containing sensitive data. Use a sanitized field sample in shared tests.

This Sigma **detection fragment** describes a command-line presence check for an already identified Windows Security 4688 source. It is a coverage check, not an alert for malicious execution. Put it in a complete rule with a Windows Security log source and your approved mapping before validating a backend.

~~~yaml
detection:
  creation:
    EventID: 4688
  command_line_present:
    CommandLine|exists: true
  condition: creation and command_line_present
~~~

For a rule intended to check a value, define distinct selections for `null` and `''` as needed. Sigma's specification places `null` in its own selection when combining it with other values. Inspect the generated query and test it against positive and negative controls. A platform may discard explicit nulls at index time, or the mapped search field may merge blank and missing states. Conversion success alone does not establish matching behavior.

## 3. Collect, detect and respond

1. **Fix the population first.** Record the source or provider, event ID and version, channel, host, time window and record identifier, plus parser and mapping revisions. Verify the underlying event count and compare raw-to-normalized examples with a stable identifier. Do this before interpreting the fraction with populated fields. Missing permission or a changed time basis can also reduce results.
2. **Look for the first change.** Compare raw field name and value, normalized representation and search-exposed field. For a field that was present in the original but missing after parsing, verify the mapping before blaming source policy. For an originally empty Event 4688 field, check policy and event version. Unapproved audit policy changes can reduce visibility, but an authorized policy change, parser update or rollout boundary can look similar. Use configuration history and independent telemetry before inferring tampering.
3. **Validate a safe response.** Test an event with a normal value, absent key, explicit null, empty string and a lookalike string. Track rates by source and schema version using only the records you are authorized to collect. If a mapping regression is confirmed, correct it through your change process and compare pre- and post-change populations. Confirm the intended rule results with the deployed backend. See [Detection validation]({{ '/wiki/detection-validation/' | relative_url }}) and [Windows process creation evidence]({{ '/wiki/windows-process-creation-evidence/' | relative_url }}).

## 4. Offline SQLite exercise

Download <a href="{{ '/assets/labs/sigma-field-presence-evidence/review-field-presence.py' | relative_url }}" download>review-field-presence.py</a>. It contains eight fictional record pairs and uses SQLite JSON functions in memory. It sends no requests or telemetry. The two records for each case represent source and indexed views already aligned by a fictional identifier. `json_type(document, '$.CommandLine')` distinguishes SQL NULL for a missing path from the text type label `null` for explicit JSON null. In contrast, testing `json_extract(document, '$.CommandLine') IS NULL` returns true for both cases. In the script a separate precondition handles missing index rows.

~~~sh
python3 review-field-presence.py
~~~

| Case | Indexed state | Presence | Naive extraction is NULL |
|---|---|---|---|
| A | Normal text | yes | no |
| B | Explicit JSON null | yes | yes |
| C | Missing key | no | yes |
| D | Empty string | yes | no |
| E | Literal text `null` | yes | no |
| F | Key renamed in transit | no | yes |
| G | No indexed record | n/a | n/a |
| H | Other event ID | out of scope | out of scope |

Expect eight rows. B and C are distinct under the presence check, and F has a populated source value. If the script reports a missing JSON function, use a Python build with SQLite JSON support. Python 3.12 and SQLite 3.53.1 were tested. This is a model for reasoning about field shape. No Sigma compiler, SIEM or Windows endpoint was exercised.

## 5. Check your reasoning

1. **Does `exists: true` imply that a command was captured?** No. It checks for a field. Check the value and confirm the source collected it.
2. **The extracted value returns SQL NULL. Did the field exist?** The extraction alone cannot distinguish missing and explicit null. Compare the JSON type and the original record.
3. **Why can F and G both suppress a detection?** F is an indexed mapping problem in this example. G leaves no indexed event to test. Investigate the pipeline stage supported by the evidence.

**Completion criterion.** Predict all eight rows and write a handoff for F and G that identifies the first verified divergence. Describe a fresh control you would run in your actual backend before relying on `exists`.

## Official references

Reviewed 2026-12-05. The examples use the Sigma rules specification v2.1.0 (August 2025), Microsoft's Windows 10-era Event 4688 reference for event versions 1 and 2, and SQLite JSON behavior verified with 3.53.1. Check the installed sensor, converter and target stack for current behavior.

- [Sigma Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) and [Sigma Modifiers](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html) · special field values, existence and backend considerations.
- [Microsoft Security Event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) · command-line field and source policy.
- [SQLite JSON functions](https://www.sqlite.org/json1.html) · `json_extract` and `json_type`.
