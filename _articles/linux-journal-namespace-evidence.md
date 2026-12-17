---
title: "Linux Journal Namespaces · Find the Stream a Service Wrote To"
description: "Trace LogNamespace, journalctl selection and preserved source fields before diagnosing a collection gap."
category: dfir
tags: [Linux, systemd, Journald, Journal Namespaces, Log Collection, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/linux-journal-namespace-evidence/
---

A service manager records that the report worker started. The service's output is missing from a default journal query and from the central search. Determine where the output was routed before deciding that it was lost.

## 1. Identify the journal that received the entry

**Journald** collects structured Linux logs. A **journal namespace** is an independent stream with its own storage and logging endpoints. The host's default namespace uses `systemd-journald.service`. A named namespace uses an instance of `systemd-journald@.service`. **`LogNamespace=`** is a systemd unit setting. It routes that unit's journal-bound stdout/stderr, native journal messages and local syslog traffic to the named instance. At the system level this routing uses a mount namespace to present the corresponding Unix-domain logging sockets. Application logs sent directly to another collector or written to their own file have a different path. Kernel and audit input in the journal goes to the default instance by default. Linux Audit collection by `auditd` remains a separate source.

| Signal | What it tells you | What to check next |
| --- | --- | --- |
| `LogNamespace=reports` | Where the service's journal traffic is configured to go | Confirm the setting applied to the incident run, including drop-ins and reload history. |
| `journalctl --namespace=reports` | Selects available records from the named namespace | Confirm boot, unit, time bounds, retention and the reader's permissions. |
| `_NAMESPACE=reports` | The entry was written by the named journald instance on an original journal that supplies the field | Preserve namespace separately when exporting if a collector could drop fields. |
| Matching machine, boot, namespace and origin cursor | The local and central views contain an entry with that origin | Compare unit and expected content as well. A confirmation for one entry does not establish complete coverage. |

## 2. Follow a normal service run

**Synthetic example.** At 09:30 UTC, a unit called `report-worker.service` logs `report generation completed` to stdout. For this invocation, the effective unit setting is `LogNamespace=reports`. A default query can show the manager's lifecycle message because the manager writes its own record. The worker's stdout entry, however, is recorded in the `reports` journal. In this example, its source export includes `_SYSTEMD_UNIT=report-worker.service`, `_NAMESPACE=reports`, a machine ID, a boot ID and an opaque cursor. The central shipper reads that namespace and preserves the source fields, so the analyst can correlate the same entry.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-journal-namespace-evidence.en.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="Read the unit setting, identify the journald instance, select the namespace and boot in the local query, then match the source identity at the collector.">
  <figcaption>A lifecycle message and a line of service output can follow different logging paths on the same host.</figcaption>
</figure>

| Reader selection | View |
| --- | --- |
| No `--namespace` | Default namespace. |
| `--namespace=reports` | The named `reports` journal. |
| `--namespace=+reports` | Default and `reports`, interleaved. |
| `--namespace='*'` | All available namespaces, interleaved. The quotes protect the asterisk from shell expansion. |

Queries remain subject to journal access and retention. A combined view is convenient, but retain origin on every exported record.

## 3. Explain missing records and suspicious changes

If a named query returns no entries, check its host, boot, time filters and permissions. Separately check whether the service actually emitted output to journald, whether the relevant namespace retained it, and whether the collector subscribed to that namespace. A permissive match on message text or PID can accidentally pair entries from separate boots, services, or hosts. A missing `_NAMESPACE` in a transformed export is an unknown source field until you verify how the exporter represents default and named records.

A namespace assignment is a legitimate way to isolate logs. A mistaken or unauthorized configuration change can move service output outside a collector's current subscription. An empty default query alone cannot distinguish those causes. Compare effective policy with deployment history. Check whether the journal still exists, what the collector read, and whether the entry can be found by its original fields. Named-instance storage settings and retention can differ. A per-namespace directory in `/var/log/journal/` does not demonstrate persistent logging because the service template's `LogsDirectory=` can create the directory even with a more restrictive `Storage=` setting.

## 4. Collect, test coverage and respond

1. **Scope the run.** Record machine ID, boot ID, UTC time range, unit name and invocation ID when present. Inspect the effective manager view and the unit files, including drop-ins. Current settings may postdate the event. Use trusted configuration history for the incident run.
2. **Read both local streams.** On an authorized Linux host with systemd and access to the relevant system journals, use scoped read-only queries. Here `-b` selects the current boot. For a prior incident use its boot ID and a bounded UTC interval. The JSON export can contain sensitive messages and metadata.
3. **Trace the collector.** Record which journal namespaces and files were subscribed, applicable filters, checkpoint identity, retention and search permissions. Preserve machine, boot, namespace, unit, source cursor and relevant time. Check transport and ingestion if the local entry is present and correctly scoped central evidence is absent. Advance no checkpoint merely to make the current view look complete.
4. **Verify recovery.** If an approved collection gap is identified, restore the intended subscription and namespace mapping through change control. Validate a benign application-generated marker that originates in the affected unit, match its origin locally and centrally, and confirm retained records cover the incident interval. A successful test marker establishes the tested path at that time.

~~~bash
systemctl show report-worker.service -p LogNamespace -p FragmentPath -p DropInPaths
journalctl -b -u report-worker.service --no-pager
journalctl --namespace=reports -b -u report-worker.service -o json --no-pager
journalctl --namespace=+reports -b -u report-worker.service --no-pager
~~~

## 5. Offline exercise · 12 synthetic journal cases

[Download the Python lab]({{ '/assets/labs/linux-journal-namespace-evidence.py' | relative_url }}). For the optional static validation, also <a href="{{ '/assets/labs/linux-journal-namespace-evidence.service.txt' | relative_url }}" download="linux-journal-namespace-evidence.service.txt">download the example unit</a>. Run the commands from the download directory on a system you control. The exercise uses Python 3.10 or later. The static check needs `systemd-analyze` and `/usr/bin/true` on the host.

~~~bash
python3 linux-journal-namespace-evidence.py

# Optional static check, from the download directory
check_dir=$(mktemp -d)
cp linux-journal-namespace-evidence.service.txt "$check_dir/report-worker.service"
systemd-analyze verify --man=no "$check_dir/report-worker.service"
~~~

Python should report **`12/12 matched`**. The fixture's `default` label is normalized data. An actual default journal entry can omit `_NAMESPACE`. Compare the uncovered default-only query with the transformed central field and the matched central case. For `local-read-unverified`, verify access and the original query's status before assessing the source. For an optional verifier error, confirm the binary and distribution's unit support. Python 3.12 executed the records. systemd 257.13 accepted the disposable unit in static verification. No service was installed or started, and the live journal-routing and shipper behavior were checked in official documentation.

## 6. Check your understanding

1. **The manager logged a successful start, but the default view lacks stdout. What should you check?** Confirm `LogNamespace=` for that invocation, then query the expected namespace and boot. The manager's event and service output have separate origins.
2. **The local record includes `_NAMESPACE=reports`; an otherwise matching central record has no namespace. Can you conclude delivery into the default stream?** The source namespace is unverified in the central representation. Trace the export and normalization before classifying it.
3. **A persistent directory exists for the namespace. What should you verify?** Check the named instance's effective storage settings and actual files covering the event time. The directory can be created independently.

**Completion.** Reproduce all twelve results. Given one synthetic run, identify a query-scope problem, a local read problem and a central provenance problem, then list the observations needed to tell them apart.

## 7. Official references

Reviewed **17 December 2026**. Upstream systemd manuals **254 and 257** describe the selected options. Distribution packaging and later releases can affect available behavior.

- Service routing and separate stores. [systemd.exec](https://www.freedesktop.org/software/systemd/man/257/systemd.exec.html#LogNamespace=) · [systemd-journald](https://www.freedesktop.org/software/systemd/man/257/systemd-journald.service.html)
- Reader selection, trusted entry fields and storage configuration. [journalctl](https://www.freedesktop.org/software/systemd/man/254/journalctl.html) · [systemd.journal-fields](https://www.freedesktop.org/software/systemd/man/254/systemd.journal-fields.html) · [journald.conf](https://www.freedesktop.org/software/systemd/man/257/journald.conf.html)
- Unit parsing and diagnostics. [systemd-analyze verify](https://www.freedesktop.org/software/systemd/man/257/systemd-analyze.html)

[Previous · Linux journal coverage]({{ '/wiki/linux-journal-coverage/' | relative_url }}) · [Next · Service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }}) · [Related · Cursor checkpoints]({{ '/wiki/linux-journal-cursor-checkpoint-evidence/' | relative_url }})
