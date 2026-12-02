---
title: "DNS Search Suffixes · Explain Extra Queries and NXDOMAIN"
description: "Connect an application name to the questions its resolver sends, then distinguish search expansion from retries and upstream lookups."
category: network
tags: [DNS, Linux, Kubernetes, Network Security, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/dns-search-suffix-evidence/
---

An application asks for `inventory.ops`, but the resolver log contains several longer names. Some are NXDOMAIN and the application still connects. Determine which process expanded the name, which question succeeded and where the failures were recorded. This chapter follows a Linux glibc-style search. Applications using other DNS libraries, local name-service modules or a browser resolver can behave differently.

## 1. Separate the input name from the DNS question

A **search suffix** is a domain the client can append to a name it was given. A **stub resolver** runs on the client side and asks a recursive resolver for answers. A **QNAME** is the name in an actual DNS question. An **absolute name** ends at the DNS root. In DNS text notation a trailing dot makes that root explicit. In a glibc DNS search, `web.test.` asks for that name without adding suffixes. A log can omit the dot in its presentation.

Linux glibc uses `ndots` as a threshold for the **first** absolute attempt, not as a permanent exclusion from searching. Its default is 1. With fewer dots than the threshold, it ordinarily tries the search list first. At or above the threshold it ordinarily tries the name as written first, and some unsuccessful responses allow later suffix attempts. The client may stop on a successful answer or handle a failure according to its resolver rules. Hosts files, per-process overrides, caching and resolver choice affect whether any packets appear.

| Evidence | What it describes | What to check next |
| --- | --- | --- |
| Application hostname | Input to name resolution | Socket/DNS library, environment, workload and input time |
| Several QNAMEs with the same leading labels | Possible distinct suffix candidates | Their order and the client's effective search list |
| One QNAME repeated | Possible retries, independent requests or traffic from different sources | Client identity, QTYPE, timestamps, transport and reply |
| Recursive resolver's upstream questions | What the recursive resolver asked after accepting a client question | Cache behavior, delegation, forwarding and [QNAME minimisation]({{ '/wiki/dns-qname-minimisation-evidence/' | relative_url }}) |

## 2. Follow a normal Kubernetes lookup

In this fictional example, a Pod in namespace `billing` uses search domains `billing.svc.cluster.local`, `svc.cluster.local` and `cluster.local`, with `ndots:5`. It calls a glibc-style DNS resolver for A records for `inventory.ops`. The input has one dot, so it first asks for `inventory.ops.billing.svc.cluster.local`. Assume that question returns NXDOMAIN. The next candidate, `inventory.ops.svc.cluster.local`, resolves the normal ClusterIP Service `inventory` in namespace `ops`. Search ends there. There is no need for a query for `inventory.ops.` in this example.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dns-search-suffix-en.svg' | relative_url }}" alt="The application supplies inventory.ops. A suffix-expanded question for the billing namespace returns NXDOMAIN. The next question for the ops Service returns an A record.">
  <figcaption>Illustrative client-side sequence for one QTYPE. The first negative response and the later success belong to different questions.</figcaption>
</figure>

Queries for AAAA records, IPv4/IPv6 lookup policies and retry behavior can change the row count. If the cluster uses a different domain, Pod DNS policy, host networking, or custom `dnsConfig`, the example search list may differ. A Pod's effective resolver configuration is the starting point. When an unexpected suffix or an incorrectly scoped zone changes which answer wins, review the trust boundary on the returned name. Benign naming collisions, stale configuration and unintended forwarding can all cause surprises. An attacker who can influence a suffix or its DNS data could steer a relative lookup, but a search-shaped burst alone does not establish that anyone did so.

## 3. Collect, detect and respond

1. **Capture the client context.** Record the original name, resolver library, timestamp, Pod UID or process identity and network context. For an authorized Pod with `cat` available, `kubectl exec POD -n NAMESPACE -c CONTAINER -- cat /etc/resolv.conf` obtains the file in that container, assuming access to the Pod's exec subresource. Compare `dnsPolicy`, `dnsConfig`, the cluster domain and, when available, approved application configuration. glibc can use `LOCALDOMAIN` and `RES_OPTIONS` from the process environment. Preserve only relevant settings and protect internal names.
2. **Compare both observation points.** At the client-facing resolver, collect UTC time, client or intermediary address, QNAME, QTYPE, response code, returned records and latency. If approved and already enabled, CoreDNS's `log` plugin provides DNS query records on standard output. Track actual source identity through NAT or NodeLocal DNSCache. Upstream recursive or authoritative logs might only show cache misses or forwarding and can have different question names. A single transaction ID is not a durable join across resolver hops.
3. **Build a timeline, then group rates.** Group by client or workload, time and expanded suffix, then verify QTYPE and full tuples for candidate pairs. Look for bursts that match the effective search list and stop after one positive response. Compare with known application and deploy activity. Also inspect persistent final failures or answers under an unapproved suffix. Break down unique original lookups where that input is available and individual DNS questions separately. A burst of suffix NXDOMAINs can raise DNS load even while application requests still succeed.
4. **Verify the effect before changing policy.** Reproduce with the same application resolver in a controlled namespace, and record both the returned address and DNS sequence. Test a known absolute DNS input where the application supports it. Generic `dig` behavior may not reproduce the system or application's search. Do not assume that appending a dot to an application URL is neutral. TLS names, origin handling and application requirements need their own test. If the evidence shows unintended expansion or leakage, review effective suffixes, forwarding scope and authorized DNS configuration changes. Confirm expected internal naming and application behavior after changes.

NXDOMAIN describes the name in the negative response. It does not always describe the application input, and it does not establish malware. NODATA, SERVFAIL and timeout are different outcomes. The lab below only models selected A questions, positive responses and NXDOMAIN. See [negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}) for cache lifetimes.

## 4. Authorized loopback lab · observe real query order

Download <a href="{{ '/assets/labs/dns_search_lab.py' | relative_url }}" download>dns_search_lab.py</a>. Use glibc Linux with Python 3 and a C compiler command named `cc`, plus glibc development headers. Run as a normal user in a private work directory. The script compiles a temporary C helper, points its resolver state at one ephemeral UDP port on `127.0.0.1`, and serves preselected A/NXDOMAIN responses. It does not edit system or cluster DNS configuration. The helper uses `res_nsearch` directly, so it does not exercise NSS, Kubernetes or the DNS path of a browser.

~~~bash
python3 dns_search_lab.py
~~~

| Input and setting | Expected questions, in order |
| --- | --- |
| `web.test`, `ndots:5` | `web.test.dev.lab.test` → `web.test.lab.test` → `web.test` |
| `web.test`, `ndots:1` | `web.test` |
| `web.test.`, `ndots:5` | `web.test` |
| `api`, `ndots:5` | `api.dev.lab.test` → `api.lab.test` |
| `api.lab`, `ndots:1` | `api.lab` → `api.lab.dev.lab.test` → `api.lab.lab.test` |

Expect `5 query-order controls passed.` The last case shows that trying the absolute name first can still be followed by search. If compilation fails, check the compiler and development headers. If socket or query operations fail, check local UDP loopback policy and glibc support. The script bounds query and compile time. Debian glibc 2.41 and Python 3.12.16 produced all five expected sequences. The answers are synthetic. Kubernetes and CoreDNS behavior were reviewed against documentation.

## 5. Check your understanding

- **The Pod received two NXDOMAINs and its HTTPS request succeeded. Is this contradictory?** No. The response can be negative for two candidates and positive for a third. Confirm the exact questions and application result.
- **Does `ndots:1` always disable search for dotted names?** No. The final lab case shows why the first absolute attempt and later search are distinct.
- **Does one upstream log prove the stub's full sequence?** No. Capture client-facing traffic or logs and account for forwarding, caching and minimisation.
- **What evidence would make an unexpected suffix actionable?** The effective client configuration, a time-matched question and response under that suffix, and corroboration that the suffix or returned destination fell outside the approved scope.

**Completion criterion.** Reproduce the five cases, then annotate a fictional timeline with application input, actual questions and the selected answer. State which missing observation would prevent attributing the expansion to a particular workload.

[Previous · DNS investigation]({{ '/wiki/dns-investigation/' | relative_url }}) · [Continue · DNS negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026.

- Linux man-pages, [resolv.conf(5)](https://man7.org/linux/man-pages/man5/resolv.conf.5.html) and [resolver(3)](https://man7.org/linux/man-pages/man3/resolver.3.html), current upstream references at review for glibc search behavior and interfaces.
- Kubernetes, [DNS for Services and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/) and [debugging DNS resolution](https://kubernetes.io/docs/tasks/administer-cluster/dns-debugging-resolution/), current documentation at review. Match cluster domain, DNS policy and version to the deployment.
- CoreDNS, [log plugin](https://coredns.io/plugins/log/), current documentation at review. Query logging requires configuration and adds overhead.
- IETF, [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.html), March 2024, DNS terminology including absolute names and the root label.
