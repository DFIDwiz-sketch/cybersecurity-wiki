---
title: "Kubernetes Gateway API · Verify HTTPRoute Status and Traffic"
description: "Check listener attachment, backend references, condition freshness and request evidence in twelve offline scenarios."
category: cloud
tags: [Kubernetes, Gateway API, HTTPRoute, Cloud Security, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/kubernetes-gateway-route-evidence/
---

A deployment shows `Accepted=True`, yet some users receive an error. The status may refer to a different listener or an old generation. Even a current status is only one part of the evidence. This guide follows one listener and one request to the backend.

## 1. Know what each object controls

A **GatewayClass** names the controller responsible for a Gateway class. A **Gateway** provides entry points called **listeners**, each with settings such as a name, protocol, port and optional hostname. An **HTTPRoute** describes which HTTP requests to match and what to do with them. Its **parent reference** asks to attach the route to a Gateway or a specific listener. A **backend reference** points to the target of a matched request.

| Question | Where to look | What the result establishes |
| --- | --- | --- |
| May the route attach? | Route `parentRefs` and listener `allowedRoutes`, including kind and namespace selection | Both sides agree to attach, subject to matching listener and hostname. |
| May it reference a Service in another namespace? | `backendRefs` and a matching `ReferenceGrant` in the **backend namespace** | The target namespace owner authorizes the cross-namespace reference. |
| Is the controller's result for this object version? | Each condition's `observedGeneration` against that object's `metadata.generation` | A match rules out an older object generation for that condition. Dependency state can change independently. |
| Did this request reach the application? | Gateway response and access log, corroborated by backend telemetry | How the observed request was handled. |

`allowedRoutes` controls attachment to the Gateway listener. `ReferenceGrant` controls the separate backend reference. A grant's `from` identifies a group, kind and source namespace. Its `to` identifies the target group and kind and can restrict the target name. A grant is scoped to its own namespace. It does not authorize an end user or replace NetworkPolicy.

## 2. Follow one normal request

**Synthetic example.** The route `apps/reports` is at generation `7`. Its parent is Gateway `edge/shared`, explicitly selecting listener `https` with `sectionName`. The listener allows routes from `apps`, and the listener and route hostnames overlap on `reports.example`. A matching request uses path `/reports/42`. The route references Service `data/reports-api` on its **Service port** `80`. A grant in `data` permits this reference from HTTPRoutes in `apps`.

1. Match the entry under `status.parents` to the normalized parent reference and the controller responsible for the Gateway's class. A route can have several parents. An omitted parent namespace normally means the route's own namespace; a missing `sectionName` can refer to the whole parent, so it cannot be interpreted as a specific listener by string matching.
2. For the chosen parent, `Accepted=True` and `ResolvedRefs=True` both report `observedGeneration: 7`. The Gateway's own `Programmed=True` refers to Gateway generation `12`. Assess its listener conditions as well. `Programmed` indicates the configuration was sent to the data plane. It is not a health check for this request.
3. The gateway log records a response for `reports.example`, `/reports/42`, and trusted request ID `r-42`. The backend records the same request and the matching response. At this point the status and the request path agree for this observation.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/kubernetes-gateway-route-evidence.en.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="A route asks to attach to a listener. Verify attachment permission, backend reference permission and the matching gateway and backend records.">
  <figcaption>Use current per-parent status for configuration and request records for traffic evidence.</figcaption>
</figure>

## 3. Interpret refusals, mixed results and misuse

| Evidence | Investigate |
| --- | --- |
| Missing status for the intended parent | Confirm that the parent exists, the controller watches it and the expected listener is selected. An out-of-scope or invalid reference may have no matching status. |
| `Accepted=False` with `NotAllowedByListeners` | Inspect listener kind and namespace rules. Verify the route owner's intended parent. |
| `ResolvedRefs=False` with `RefNotPermitted` | Check whether the target owner approved the reference. Check the backend namespace and the grant's actual scope. |
| `ResolvedRefs=False` with `BackendNotFound` | Check the Service name and namespace and the reported reason/message. Compare the backend reference port to the Service port. |
| Fresh positive conditions with no backend request | Verify request hostname and path, listener and route selection, and data-plane and Service endpoint evidence. |

An accepted route can still have an invalid backend reference. In an ordinary forwarding rule, the spec requires a `500` for traffic that would have been sent to an invalid reference. If equal weights split requests between one valid and one invalid backend, the invalid share is expected to error. A valid Service with no ready endpoints is a separate failure and can yield `503`. A single status code alone cannot establish which condition caused the response.

An unexpectedly broad listener or grant can expose a backend outside the intended team boundary. Compare the live objects to approved deployment intent and the actual request path. A new host match, broad scope or an HTTP error may also follow a legitimate rollout. Attribute a change using trusted control-plane evidence.

## 4. Collect, detect and respond

1. **Record the object generations and ownership.** On an authorized cluster with the Gateway API CRDs and read permissions, collect the selected route, Gateway, grants, Service, and all matching EndpointSlices. Use the installed controller and GatewayClass to scope observations. Preserve UIDs, conditions with reasons, timestamps and observed generations. Conditions on different objects must be compared against their own object's generation.
2. **Collect the change trail.** If Kubernetes Audit is enabled and the policy covers the resource or subresource, retain actor, verb, resource, namespace and UTC time. Request or response bodies depend on the audit level. Managed offerings may handle configuration and collection differently. Compare the current object with version-controlled intent.
3. **Confirm the traffic.** Record the observed listener, hostname and path without sensitive query parameters, then correlate the gateway and backend records by a reliable request ID where available. Request sampling, retries and missing logging can leave a gap. Compare endpoint readiness and controller-specific status before inferring a failed application request.
4. **Restore the approved boundary.** If the change is unauthorized, preserve original evidence, coordinate with Gateway and backend owners, and restore the intended attachment or grant. Test a harmless expected request only on managed infrastructure. Also confirm that access outside the approved route scope is denied, using the same approved test environment.

~~~bash
kubectl -n apps get httproutes.gateway.networking.k8s.io reports -o json
kubectl -n edge get gateways.gateway.networking.k8s.io shared -o json
kubectl -n data get referencegrants.gateway.networking.k8s.io -o json
kubectl -n data get svc reports-api -o json
kubectl -n data get endpointslices.discovery.k8s.io \
  -l kubernetes.io/service-name=reports-api -o json
~~~

The commands are read-only examples using synthetic resource names. The namespace-level grant listing requires list access. Review the output locally and avoid publishing cluster addresses or identifiers.

## 5. Offline exercise · twelve evidence cases

[Download the Python lab]({{ '/assets/labs/kubernetes-gateway-route-evidence.py' | relative_url }}). Run it with Python 3.10 or later in a directory you control.

~~~bash
python3 kubernetes-gateway-route-evidence.py
~~~

Expect **`12/12 matched`**. Compare a true condition for another listener, a stale reference condition, and a current grant denial. Then compare `request-outcome-unconfirmed` with `request-corroborated`. The script models one explicitly named listener and an already matched response record, using normalized synthetic snapshots. It does not emulate a controller, infer HTTP outcomes or contact a cluster. If Python cannot find the script, run it from the download directory. Python 3.12 executed these cases. The live Kubernetes commands and controller behavior were reviewed in documentation.

## 6. Check your understanding

1. **Another parent reports `Accepted=True`. What can you say about your listener?** Nothing conclusive from that row. First match the intended parent and controller, then check condition freshness and listener scope.
2. **Can a ReferenceGrant make a listener accept a route?** Attachment still depends on the route and listener policy. The grant approves a separate cross-namespace reference.
3. **Everything reports success, but the application has no matched entry. What is supported?** Configuration success may be supported. Request delivery remains unconfirmed until the serving path is corroborated.

**Completion.** Reproduce all twelve cases and identify the evidence that answers attachment, backend reference permission and actual request handling for one listener.

## 7. Official references

Reviewed **17 December 2026**. The API example uses the Gateway API **1.6** specification and the **v1.6.1** release. Check the installed CRDs and controller's supported features when applying it elsewhere.

- API shapes and backend error semantics. [Gateway API 1.6 specification](https://gateway-api.sigs.k8s.io/reference/api-spec/1.6/spec/) · [v1.6.1 release](https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.1)
- Conditions and namespace ownership. [Troubleshooting and status](https://gateway-api.sigs.k8s.io/docs/concepts/troubleshooting/) · [Cross-namespace attachment](https://gateway-api.sigs.k8s.io/guides/user-guides/multiple-ns/) · [ReferenceGrant](https://gateway-api.sigs.k8s.io/reference/api-types/referencegrant/)
- Control-plane evidence and audit levels. [Kubernetes Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

[Previous · Kubernetes NetworkPolicy]({{ '/wiki/kubernetes-network-policy-evidence/' | relative_url }}) · [Next · EndpointSlice evidence]({{ '/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }})
