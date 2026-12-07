---
title: "Active Directory Global Catalog · Explain Missing Search Results"
description: "Compare a Global Catalog search with a domain lookup and use nine offline cases to interpret missing attributes."
category: active-directory
tags: [Active Directory, LDAP, Global Catalog, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/ad-global-catalog-evidence/
---

**Learning path** · [Active Directory fundamentals]({{ '/wiki/active-directory-fundamentals/' | relative_url }}) → Global Catalog evidence → [AD replication evidence]({{ '/wiki/ad-replication-change-evidence/' | relative_url }}).

An identity inventory finds a user in one Active Directory domain, but its forest-wide job reports that the user has no classification. Another report leaves the user out entirely. Start by checking which LDAP endpoint the reports used, which attributes their filters required, and which attributes were available in that view.

## What each endpoint shows

In Active Directory Domain Services (AD DS), a **forest** groups domains with a common schema. A **naming context** is a directory partition with its own scope and replication. The **Global Catalog (GC)** gives a read-only LDAP view spanning the forest's domain, schema and configuration naming contexts. The **partial attribute set (PAS)** specifies the attributes included in the GC view. A GC server is also a domain controller (DC). Its ordinary LDAP endpoint and its GC endpoint provide different views even on the same machine.

<figure>
  <img src="{{ '/assets/diagrams/ad-global-catalog-evidence-en.svg' | relative_url }}" alt="A known object is located through the forest-wide Global Catalog view. An omitted attribute is checked against the schema, then verified with a scoped read in the object's own domain.">
  <figcaption>Use the GC to locate the object and verify the attribute with a scoped read in its owning domain. Use a stable object identifier to connect the two results.</figcaption>
</figure>

| Evidence | What to use it for | Limit |
|---|---|---|
| GC LDAP on TCP 3268, or GC over TLS on 3269 | Find objects across the forest within the chosen base and scope, using GC-visible filter attributes | Objects in other domains can be represented by partial replicas. A returned object may lack a requested attribute. |
| Domain LDAP on TCP 389, or LDAP over TLS on 636 | Check a known object against a DC with a full replica of its owning domain | The result still depends on caller permissions, attribute semantics and the state of that replica. A port number alone does not verify encryption or bind protection. |
| Schema `attributeSchema` entry | Determine if the attribute belongs to the forest PAS | Read the actual schema for the forest under investigation. Requested attributes can also be subject to other replication or visibility restrictions. |
| RootDSE | Record the answering DC, schema and default naming contexts, and GC readiness where reported | Readiness does not prove every relevant change has already arrived. Record the selected endpoint as well. |

The schema signals PAS membership if `isMemberOfPartialAttributeSet` is TRUE **or** `systemFlags` has `FLAG_ATTR_REQ_PARTIAL_SET_MEMBER` (`0x2`). In a GC partial view, a comparison using a non-GC attribute can fail to match, and a requested non-GC attribute can be absent from a returned object. This matters separately for the **filter** that chooses objects and the **requested attributes** returned after selection. An RODC's GC view is further limited by the filtered attribute set. Linked and constructed attributes have additional rules. For this lesson, use an ordinary fictional single-valued attribute on an object in another domain.

## Walk a normal cross-domain read

An approved inventory job uses a GC in `root.example` to locate one known test object in `branch.root.example`. A scoped identity lookup returns the object's distinguished name (DN), which identifies its directory location, and `objectGUID`, which identifies the object across these two views. The job asks for fictional `labAuditTier` along with the identity fields. The attribute is omitted by the GC. The current schema shows it is outside the PAS. A scoped read on a DC holding the full `branch.root.example` domain replica returns the same GUID and `labAuditTier=standard`.

Now consider a query in that same GC partial view whose filter *requires* the value of `labAuditTier`. The known object can disappear from the result even though the value exists on its owning domain's DC. Compare the original filter and requested field list with the successful identity-only lookup. If the two outputs instead return different GUIDs for the same display name, resolve identity before comparing values.

## Collect and investigate

1. **Preserve the lookup context.** Record the collector or application, authenticated identity where known, answering server and port, UTC timestamps, base DN, search scope, requested attributes and filter, result code, result count and whether pagination finished. Keep object GUID, DN and owning domain. Restrict access to raw queries and results because they can include personal data.
2. **Test alternatives in order.** Verify the original search completed and that the intended naming context is in scope. Check whether a filter term or just a returned field is missing from the GC projection. Confirm the schema and compare a base-scoped read of the known object in its owning domain under the same authorized identity when possible. If a PAS member is unexpectedly missing or differs, examine access controls, replication state, schema visibility on the specific DC and collection times. Do not infer a deletion from an empty result.
3. **Review changes and unusual reads.** Reconnaissance can resemble an approved catalog inventory job. Compare requester, source, scope, frequency and result size to known applications. If Directory Service diagnostic logging and thresholds were enabled, Event **1644** can show qualifying searches on the answering DC. It is a diagnostic subset, so an empty log cannot establish absence of activity. For an unexpected PAS schema change, Security Event **5136** may show object and attribute changes if Directory Service Changes auditing and the applicable write SACL were in place. Compare with the schema change approval and replica state. A proposed PAS expansion changes data replication scope. Review ownership, sensitivity, permissions and downstream dependencies before approval.
4. **Record the evidence gap.** Mark whether the result was missing at one endpoint, omitted from the requested view, inaccessible, or unverified because pagination or coverage was incomplete. A repeat from the owning domain can clarify the current state. If the issue is historical, examine replication evidence and the configuration or audit timeline for the relevant time window.

## Offline lab · nine synthetic comparisons

Download [review-gc-evidence.py]({{ '/assets/labs/ad-global-catalog-evidence/review-gc-evidence.py' | relative_url }}){: download="review-gc-evidence.py"} to a training directory. Use Python 3.8+. The fixtures represent already-extracted observations for a foreign-domain object, an ordinary attribute and two read-only views. They contain no real DNs or GUIDs. The script does not contact LDAP, authenticate or change the schema.

```sh
python3 review-gc-evidence.py
```

| Cases | Expected conclusion |
|---|---|
| `matched`, `same-name-different-id` | Confirm agreement only after matching the object identity. |
| `outside-pas`, `filter-outside-pas` | A returned object can lack a value. A filter requiring that value can exclude the entire object in the GC partial view. |
| `incomplete-page`, `gc-object-missing` | Distinguish an incomplete search from a completed search whose result still needs investigation. |
| `stale-or-context-mismatch`, `pas-member-missing`, `neither-returned-value` | Compare replica and query context. Record missing values as unobserved while ruling out visibility and other causes. |

Expect nine output lines and exit status zero. To test a failure, change the `matched` expected result in a copy to `different-objects` and confirm the script exits nonzero with a mismatch. If it cannot start, check the directory and Python version. **Validation scope** · The offline cases and failure control ran on cloud Linux with Python 3.12. Active Directory, schema and event behavior were reviewed against Microsoft documentation.

## Knowledge check

1. **A GC result has a DN and GUID but omits an attribute that exists on the owning domain DC. What do you check first?** Verify the query scope and requested attributes, then the actual PAS membership, the answering DC and your permissions.
2. **Can a non-PAS filter and a non-PAS requested field produce the same outcome?** A filter that requires that value can omit the whole object. The requested field can be absent from an otherwise successful object result.
3. **Two results have the same display name and different GUIDs. Should you interpret different values as replication lag?** First establish which object is the intended one. The query returned two identities.

You are done when you can explain all nine fixture outcomes and write a timeline entry with the two endpoints, scopes, identities and the reason an attribute or object was not observed.

## Official references

Reviewed **2026-12-08**. The April 2025 MS-ADTS Global Catalog section describes the AD DS view. Windows Server diagnostic guidance applies when the relevant DC logging, audit policy and thresholds are configured.

- [Microsoft Open Specifications · GC view](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/54fb1015-3590-44e2-b4a1-b6bf4abaf7ba)
- [Microsoft Open Specifications · schema attributes and PAS membership](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cf133d47-b358-4add-81d3-15ea1cff9cd9)
- [Microsoft Learn · searching the Global Catalog](https://learn.microsoft.com/en-us/windows/win32/ad/searching-global-catalog-contents)
- [Microsoft Learn · LDAP and GC ports](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements)
- [Microsoft Learn · RootDSE](https://learn.microsoft.com/en-us/windows/win32/adschema/rootdse)
- [Microsoft Learn · LDAP diagnostic Event 1644](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event1644reader-analyze-ldap-query-performance)
- [Microsoft Learn · audit Event 5136](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136)
