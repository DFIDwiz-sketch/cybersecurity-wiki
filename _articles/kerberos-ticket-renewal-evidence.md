---
title: "Kerberos Ticket Renewal · Read Expiration, Cache, and KDC Evidence"
description: "Separate ticket expiration from the renewal deadline, then correlate a cache snapshot with domain controller evidence."
category: active-directory
tags: [Kerberos, Ticket Renewal, Active Directory, Windows Security Events, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/kerberos-ticket-renewal-evidence/
---

A workstation shows a Kerberos ticket that expires at 18:00 UTC and a renewal deadline a week after the original sign-in. At 18:30, can the workstation still use that ticket? The two times govern different decisions. Understanding them helps explain why a long-running job stops, why an account can still appear in service logs after a directory change, and why a renewal event need not mean a person just signed in. Start with the [Kerberos authentication guide]({{ '/wiki/kerberos-authentication/' | relative_url }}) for the initial and service ticket exchanges.

## 1. Read the two limits

A ticket-granting ticket (**TGT**) lets a client ask the Key Distribution Center (**KDC**) for service tickets. A **service ticket** is presented to the intended service. A **cache** holds credentials for a particular client principal and logon or cache context. Renewal provides continuity without repeatedly performing initial authentication. The KDC can issue a replacement instance while enforcing a limit on the renewal chain.

| Evidence | What it controls | How to interpret it |
|---|---|---|
| `starttime` and `endtime` | Validity window of the current ticket instance. The protocol falls back to `authtime` when `starttime` is absent. | Compare with the evaluating host's time and permitted skew. The current ticket has a bounded lifetime. |
| `RENEWABLE` and `renew-till` | Whether the ticket is marked renewable and the upper bound for that renewal chain. | A future limit alone does not restore an expired ticket. Missing metadata can make the decision inconclusive. |
| `RENEW` request option | Asks the KDC to issue a renewal through the TGS exchange. | A request is different from a successful reply. Read the applicable result and policy. |
| Fresh initial authentication | The AS exchange can issue a new TGT under current policy. | A new ticket with new times alone does not tell you whether it came from renewal or a new AS exchange. |

Under normal policy, request renewal before the current ticket expires and before its renewal deadline. In the RFC model, a successful renewal's end time is the earlier of the old renewal limit and the new start plus the old ticket's lifetime. A future renewal deadline does not extend the current instance by itself. MIT Kerberos documents that clock-skew tolerance can make a ticket that appears expired in a client snapshot still renewable close to the boundary. Compare client and KDC clocks before classifying a boundary case.

## 2. Follow one normal renewal

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kerberos-ticket-renewal-evidence.svg' | relative_url }}" width="360" height="326" alt="A Kerberos ticket valid from 08:00 to 18:00 is presented to the KDC at 17:00. The replacement ends at 03:00 the next day. Both tickets share the same renewal deadline.">
  <figcaption>A fictional UTC example. Each ticket has its own expiration. The replacement remains within the existing renewal deadline.</figcaption>
</figure>

At 08:00 UTC on December 2, a test account receives a renewable TGT ending at 18:00 UTC. Its renewal deadline is December 9 at 08:00 UTC. At 17:00 on December 2, it requests renewal. The KDC checks the presented ticket, the request and its policy. In the example it succeeds and issues a replacement starting at 17:00 with a new session key. Ten hours later is December 3 at 03:00, which is earlier than December 9 at 08:00, so the replacement ends at December 3 at 03:00. The cache can hold the replacement and present it later to request a service ticket. That later request and any subsequent service access are separate steps.

Near the final limit, the window shrinks. If the previous instance ran from December 8 at 19:00 to December 9 at 05:00, renewal at 04:00 would nominally reach 14:00. The December 9 08:00 deadline caps the replacement at 08:00. The examples use round numbers with synchronized clocks. Microsoft documents 10 hours for the TGT and 7 days for its renewal as Group Policy protocol defaults. Actual ticket and account policy matter, including exceptions such as Protected Users in supported AD configurations.

## 3. Correlate renewal with host and service evidence

1. **Collect time and cache context.** Document the observation time in UTC, original offset, endpoint, account and realm, ticket target, flags, start/end/renewal values, and Windows logon ID or MIT cache context. On a supported Windows system, run `klist tickets` in the affected approved sign-in context and identify the relevant `krbtgt` entry and realm. On a host using MIT Kerberos, `klist -f` lists the selected cache and flags, where `R` means renewable. Check the cache's owner and selection if it is empty. Save only authorized metadata. Do not export the credential cache, encoded tickets or keys. Use [NTP and clock evidence]({{ '/wiki/ntp-clock-evidence/' | relative_url }}) if clocks disagree.
2. **Check the KDC, then the service.** In Windows AD, event **4770** is a success event on a domain controller under **Audit Kerberos Service Ticket Operations**. Enable or verify success auditing and collection on the relevant DCs before relying on absence or counts. Retain DC, event time, requesting account and realm where available, `ServiceName`, `ServiceSid`, `IpAddress` and the original event. Microsoft's sample includes `ServiceName=krbtgt`. Verify the service identity in your domain before treating a record as TGT-related. Event labels and the service account field are not a full SPN or a ticket lifetime. Compare with initial TGT issuance evidence (successful 4768 with Kerberos Authentication Service success auditing), other service-ticket activity and the endpoint snapshots. A successful renewal establishes KDC processing. Confirm application access or impact with records from the actual service.
3. **Investigate context changes.** Renewals from an unfamiliar endpoint or after a documented account change may warrant review because misuse of still-valid cached credentials is possible. Build baselines for service accounts and long-lived sessions. Normalize IPv4-mapped IPv6, check whether an address is shared or translated, and correlate with independently observed device/logon identity and service actions. The KDC event's source address alone cannot identify the person or device. A missing renewal event could reflect different DC coverage, an expired cache, fresh initial authentication or missing logs.
4. **Respond at the affected boundary.** Preserve logs and cache metadata before altering sessions. For suspected credential misuse, coordinate account containment with the identity owner and review affected service sessions with their owners. Interpret the account-change time against DC replication and collection coverage. A directory action can affect future KDC decisions, while already-issued service tickets and active sessions need their own checks. When scheduled jobs fail, compare the effective policy and clock state before changing renewal settings. [AD account lifecycle evidence]({{ '/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})

The commands above are read-only and apply to their respective clients. A current snapshot cannot prove which ticket existed hours earlier. Comparing snapshots from the same authorized test context before and after normal renewal is an optional follow-up. Compare within that same cache and realm, and look for corresponding KDC or service evidence without sharing ticket contents. The practice below uses only synthetic metadata.

## 4. Offline practice · Classify seven snapshots

Download <a href="{{ '/assets/labs/kerberos-ticket-renewal-evidence/ticket-windows.csv' | relative_url }}" download>ticket-windows.csv</a> in an authorized environment with Python 3. Each row represents one fictional cache observation. UTC offsets are mandatory. The exercise uses half-open intervals and synchronized clocks, excludes policy exceptions and grace periods, and produces a projected end if timing permits. The calculation cannot prove that a renewal request was sent or accepted.

Save the code as `review_ticket_windows.py` beside the CSV and run `python3 review_ticket_windows.py ticket-windows.csv`.

```python
import csv
import sys
from datetime import datetime, timezone


def utc(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        raise ValueError("timestamp needs a UTC offset")
    return instant.astimezone(timezone.utc)


def assess(row):
    start, end, now = (utc(row[name])
                       for name in ("start", "end", "observed_at"))
    if end <= start:
        raise ValueError("end must follow start")
    if row["renewable"] == "no":
        return "nonrenewable"
    if row["renewable"] != "yes" or not row["renew_until"]:
        return "renewal-evidence-incomplete"
    limit = utc(row["renew_until"])
    if limit < end:
        raise ValueError("renewal limit precedes end")
    if now < start:
        return "check-clock-or-start"
    if now >= limit:
        return "renewal-limit-reached"
    if now >= end:
        return "ticket-lifetime-ended"
    projected = min(limit, now + (end - start))
    return "window-open " + projected.isoformat().replace("+00:00", "Z")


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], assess(row)) for row in csv.DictReader(file)]
for name, result in results:
    print(name, result)
```

| Case | Expected result | Interpret it |
|---|---|---|
| regular | `window-open 2026-12-03T03:00:00Z` | The old lifetime fits before the limit. |
| capped | `window-open 2026-12-09T08:00:00Z` | The existing deadline truncates the new interval. |
| expired | `ticket-lifetime-ended` | The current ticket has ended even though the deadline is in the future. |
| past-limit | `renewal-limit-reached` | The deadline has passed and the ticket cannot carry the chain further. |
| no-flag | `nonrenewable` | The renewable flag is explicitly absent. |
| no-deadline | `renewal-evidence-incomplete` | Capture the missing time before deciding. |
| bad-clock | `check-clock-or-start` | Check source time, timezone and ticket start before assigning a cause. |

If the cap is missed, check whether the calculation chooses the earlier date. If the input is rejected with an offset error, consult the original timestamp and its known timezone rather than appending `Z` to local time. For a control, remove the final `Z` from the first row's observation time in a copy of the CSV. It should exit nonzero before any output labels. The released CSV and that control were executed with Python. The Windows and MIT commands, event schema and protocol rules were reviewed against official documentation.

## 5. Check your reasoning

1. **The cache ends at 18:00 and can be renewed until next week. What can you conclude at 18:30?** The current instance is past its end in the example. The later deadline does not revive it. Check whether a replacement or newly issued ticket exists.
2. **Event 4770 says `krbtgt`. Did the user open a file?** The DC logged a renewal for a ticket associated with that service identity. Verify the service identity and check the actual file server for access evidence.
3. **A cache's end time moved later. Was it renewed?** The move is consistent with renewal or fresh issuance. Compare the cache context, the two deadlines, the DC records and the observed request type before deciding.

Finish when you can reproduce all seven labels and the invalid timestamp rejection, and can name which source answers each question about ticket time, KDC processing and service access.

## Official references

Reviewed December 2, 2026. Protocol defaults and historical event examples should be compared with effective settings and source events.

- Kerberos V5, July 2005, especially renewal and ticket time fields. [RFC 4120 §§2.3, 3.3.3, 5.3](https://www.rfc-editor.org/rfc/rfc4120.html)
- Windows Group Policy Kerberos defaults, April 2024 documentation, and account-specific controls. [MS-GPSB Kerberos Policy](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/0fce5b92-bcc1-4b96-9c2b-56397c3f144f), [Microsoft Protected Users guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts)
- Windows Event 4770 version 0 and its audit subcategory. The example schema documentation was updated September 2021. [Event 4770](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4770), [Audit Kerberos Service Ticket Operations](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-kerberos-service-ticket-operations)
- Initial TGT auditing, including the updated 4768 schema on Windows Server 2016 and later after the January 2025 security update. [Event 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- Cache inspection across Windows Server 2016–2025 and Windows 10–11, and MIT Kerberos release documentation. [Windows klist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist), [MIT klist](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/klist.html), [MIT kinit renewal notes](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kinit.html)

## Follow Kerberos ticket fingerprints across DCs

[Kerberos ticket hash evidence]({{ '/wiki/kerberos-ticket-hash-evidence/' | relative_url }}) shows how to link a 4768 response with a 4769 request and check service acceptance separately.
