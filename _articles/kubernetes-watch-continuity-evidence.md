---
title: "Kubernetes API Watch · Verify Continuity After a Disconnect"
description: "Distinguish snapshots, watch checkpoints and lost history with eight offline evidence cases."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/kubernetes-watch-continuity-evidence/
---

**Learning path** · [Kubernetes API audit logs]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) → watch continuity → [EndpointSlice routing evidence]({{ '/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }}).

A security collector sees an EndpointSlice before and after a connection failure. Both snapshots show the same backend. Did the backend stay the same throughout the outage? The answer depends on whether the collector could resume from its last saved checkpoint and actually processed the intervening events. A backend can be added and removed between two identical snapshots.

## Start with a snapshot, then follow changes

- **List** returns a collection at a point in its history. A paginated list is a baseline only after all pages from that snapshot have been read. The watch starts from the **collection** `metadata.resourceVersion`, which can differ from each item's version.
- **Watch** streams changes for a specific API resource and request scope. For a conventional list-then-watch, reuse the same cluster, resource, namespace scope and selectors. Send the saved `resourceVersion` back unchanged. The API uses it as a cursor. It is neither a UTC timestamp nor a count of events observed by the collector. Kubernetes v1.35 and later require orderable versions for the same resource type served by kube-apiserver. That does not make numeric gaps a loss detector or make versions comparable across resource types or clusters.
- **Checkpoint** means the last stream position the collector can safely resume from. Save the position only after the relevant earlier events have been applied or recorded durably, according to the collector's processing guarantees. If it saves the position before doing the work, the next watch can start beyond events the collector never recorded.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-watch-continuity-en.svg' | relative_url }}" alt="A list establishes the snapshot and a watch applies changes. After disconnection, try the saved checkpoint. If history is available, resume. If Kubernetes returns 410, rebuild from a list and keep the prior observation gap marked.">
  <figcaption>A new list restores a baseline for future monitoring. Events from an unavailable interval require independent evidence.</figcaption>
</figure>

| Evidence | What it establishes | What to verify next |
|---|---|---|
| List collection version | Point-in-time collection for the requested scope | Pagination finished and scope matches the watch |
| `ADDED`, `MODIFIED`, `DELETED` | Object entered, changed within, or left the watched result set | Compare object UID and selectors. On a filtered watch, leaving the set can reflect a selector change while the object still exists. |
| `BOOKMARK` | Server sent all changes for that watch scope through the indicated version | Confirm the collector processed earlier events before saving the bookmark. No object changed merely because a bookmark arrived. |
| Stream ended or timed out | The connection stopped | Inspect the next request's cursor and whether it was accepted. A close by itself does not establish a loss. |
| HTTP 410 or watch `ERROR` with status code 410 for an expired cursor | The requested watch position is unavailable | Invalidate the old working baseline, record the gap and relist. Record request type because an expired pagination token can also return 410. |

Ordinary bookmarks are optional, even when requested with `allowWatchBookmarks=true`. Their arrival interval is unspecified. For the separate **streaming list** API behavior, `sendInitialEvents=true` with `resourceVersionMatch=NotOlderThan` requests the initial snapshot as synthetic `ADDED` events. Use the end-of-initial-events bookmark to distinguish initial synchronization from ongoing changes when using that mode. Confirm feature and client behavior on the deployed release. The examples below use conventional list-then-watch.

## Read a normal sequence and a recovery

Consider a fictional workload where the detection collector watches EndpointSlices for one Service. It lists at collection version `501`, applies a change at `508`, and processes a bookmark at `520`. On an ordinary disconnect it requests a watch at `520`. If accepted, the new stream can deliver changes after that checkpoint. The investigator still checks client-side processing. An API audit `ResponseStarted` with 200 records that headers were sent for that request. Even `ResponseComplete` does not show what the collector persisted.

If the resume at `520` fails with 410 because history has aged out, a fresh scoped list at `560` restores the current view. The collector can restart from `560` and should retain a gap marker for the old interval. An unchanged result at `560` cannot rule out an intervening add-and-remove. Differences between `520` and `560` cannot tell you when changes happened or how many occurred.

## Collect evidence and respond

1. **Preserve the scope and timeline.** Record cluster and API resource, the collector identity, namespace, selectors, collector version, connection request and response times in UTC, original and accepted checkpoints, the last applied event, and relist completion. Record error codes from the HTTP handshake and from the stream body separately. Preserve audit ID and policy coverage when present. Record clock offset or uncertain correlation. Avoid copying sensitive objects, credentials or bearer tokens into investigation notes.
2. **Check the collection path.** Use API audit logs to examine identity, watch scope and recorded stages, collector logs to examine reconnects and application of events, and API or proxy logs to corroborate a timeout or reset. Audit policy and the backend must cover the operation and stage. Keep stream errors and audit events distinct. A missing audit record can result from policy or delivery gaps. The request log cannot reconstruct the watch body.
3. **Distinguish failures and possible misuse.** Repeated gaps, slow relists or a collector stuck on the same cursor warrant investigation. Compare network and controller restarts, processing backlog, and API-server health before attributing intent. Review unexpected identities or namespace scopes against RBAC and approved configuration. `list` and `watch` can expose the contents of Secrets, so review excessive read permissions even when you see no write requests. A `403` calls for an authorization check and is a different signal from expired history.
4. **Restore and bound conclusions.** Rebuild the baseline in the same scope and verify the collector resumes and applies new events. For a suspected unauthorized routing change during the gap, correlate covered API mutation records, object UID, deployment or reconciliation history, and proxy or flow evidence. Report which interval cannot be reconstructed and which sources were missing. A matching EndpointSlice snapshot establishes API state at capture time. Confirm forwarding separately.

## Offline lab · eight fictional sequences

Download [review-watch.py]({{ '/assets/labs/kubernetes-watch-continuity-evidence/review-watch.py' | relative_url }}){: download="review-watch.py"} into a training directory. Run it with Python 3.8 or later. The fixture normalizes a completed list to `LIST`, a successful watch request to `OPEN`, an applied object to `APPLIED`, and a confirmed expired checkpoint to `GONE`. It reads no credentials and opens no connections.

```sh
python3 review-watch.py
```

| Cases | Expected distinction |
|---|---|
| `normal-change`, `progress-only` | Both save a checkpoint, but only the first applies an object change. |
| `ordinary-close`, `resume-confirmed`, `resume-unverified` | Identify a retry opportunity, an accepted resume from the exact saved cursor, and a resume whose continuity is unverified. |
| `history-unavailable`, `new-baseline-old-gap` | Invalidate the cursor. A new baseline enables future monitoring while the old gap remains marked. |
| `access-denied` | Check the caller and authorization policy before retrying. |

Run from the directory that contains the file. All eight scenario lines should print and the command should exit with status zero. A changed fixture may return a mismatch showing the expected and observed tuples. For a negative control, change the expected checkpoint in `progress-only` from `520` to `521` in a copy and confirm a nonzero result. **Execution scope** · The lab ran on cloud Linux with Python 3.12. Kubernetes API behavior and audit collection were reviewed in documentation. The script models evidence decisions without running a cluster or a watch client.

## Check your understanding

1. **The list version is 501 and one item's version is 470. Which value starts the watch?** Use 501 after reading the whole list for that scope.
2. **The API log shows 200 and the last client record is a bookmark. Can you conclude the collector indexed all prior events?** No. The server's progress and the collector's durable processing are separate observations.
3. **After 410 and relist, the object looks unchanged. Can you close the gap?** No. Preserve the gap and seek independent mutation records and runtime evidence.

You are done when you can identify the source and scope of the resume cursor, explain all eight fixture outcomes, and write a one-sentence gap statement with confirmed endpoints and evidence limits.

## Official references

Reviewed **2026-12-08** using Kubernetes v1.37 documentation (release series current in late 2026). The conventional list/watch path applies to the examples. Streaming lists and client-specific recovery behavior should be checked against the installed server and client versions.

- [Kubernetes API concepts · watches and bookmarks](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes)
- [Kubernetes API concepts · resource versions](https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions)
- [Kubernetes auditing · stages and policies](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes RBAC good practices · listing Secrets](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets)
- [Kubernetes client-go RetryWatcher · example of handling an in-stream Status](https://github.com/kubernetes/client-go/blob/master/tools/watch/retrywatcher.go)

For controller failover, use [Kubernetes Lease leader handoff evidence]({{ '/wiki/kubernetes-lease-election-evidence/' | relative_url }}) to correlate API responses, holder changes and actual task processing.
