---
title: "Kubernetes Image Evidence · From Requested Tag to Runtime Manifest"
description: "Trace a Kubernetes container to an OCI index and its platform manifest, and distinguish runtime evidence from a mutable tag or an opaque image ID."
category: cloud
tags: [Kubernetes, OCI, Container Images, Software Supply Chain, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /ko/wiki/kubernetes-image-digest-evidence/
---

**Learning path** · [Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) → runtime image evidence → [Build provenance]({{ '/wiki/artifact-provenance-evidence/' | relative_url }}).

Two Pods list the same image tag but report different image identifiers. An authorized release may simply run on two CPU architectures. A tag could also have moved since the original deployment. To distinguish these cases, follow the actual Pod, the node that hosted it, and the registry objects by digest.

## What each identifier represents

A **registry** stores and serves image content. A **repository** is a named collection in that registry. A **tag**, such as `release-27`, is an alias for a manifest or an image index. Registry policy may lock tags, but an alias has no content identity on its own. A **digest** such as `sha256:…` identifies the exact bytes of a particular object. A **descriptor** records that object’s digest, media type and byte length. Compare like objects before comparing digests.

| Evidence | What it tells you | What to compare it with |
|---|---|---|
| Deployment template or stored Pod spec `image` | The image reference requested at that stage | Compare the admitted Pod with the controller template. Admission can alter a submitted Pod. |
| OCI image index | A list of descriptors, which can reference different OS and CPU builds | Verify the raw index bytes against the approved index digest, then identify the applicable platform descriptor. |
| OCI image manifest | Descriptors for one image’s config and ordered filesystem layers | Compare its digest with the platform descriptor and the manifest identified by runtime evidence. |
| OCI image config | Per-image configuration and the root filesystem’s uncompressed layer identities | Compare a confirmed config ID with the manifest’s config descriptor. Layers and manifest are separate objects. |
| Container status `imageID` | The identifier reported through Kubernetes status for that container observation | Preserve the raw value. Use evidence from your runtime to identify the object it refers to before comparing it. |

## Follow the decision from admission to execution

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-image-digest-en.svg' | relative_url }}" alt="Read the admitted Pod image reference, verify the approved OCI index digest, select the expected child manifest by platform, and compare it to the manifest established for the actual container instance.">
  <figcaption>An index describes a release across platforms. The node’s runtime evidence is linked to one container instance, which must be checked against its platform manifest.</figcaption>
</figure>

1. Capture the **admitted Pod**, including its UID (unique identifier), container name and `imagePullPolicy`. A Deployment’s template can change after an older Pod has started.
2. The kubelet (node agent) calls the container runtime. `Always` requests resolution at container start and can reuse layers already cached for the resolved image. `IfNotPresent` prefers a locally available image. `Never` relies on local content. The default is assigned when Kubernetes creates the object and does not automatically change when its image is later edited. Read the stored policy.
3. Resolve the relevant registry reference using the historical or pinned digest. A reference pinned to an **index** fixes the index bytes and therefore its child references. Different platforms can still select different manifests within that index.
4. Establish the running instance from container ID, start time or termination state, and node platform. Verify the child descriptor and map the runtime reference to a **manifest** before deciding whether it is the approved child. Match on OS, architecture and, where relevant, variant or other runtime platform constraints.

In a fictional rollout, finance-api’s approved index `I` contains Linux/amd64 manifest `M1` and Linux/arm64 manifest `M2`. Both are valid selections of the same release. If an arm64 Pod can be mapped to a distinct Linux/arm64 manifest `M3` outside the approved index, there is a discrepancy to investigate. If the only observation is a raw ID whose object type is unknown, keep the result unresolved while you collect runtime metadata. Looking up the tag in the registry today cannot recreate its earlier mapping.

## Collect, detect and respond

| Signal | Collect or check | Response |
|---|---|---|
| Same tag, different runtime IDs | Node platform, stored image references, start times, identifier semantics, and approved index children | Check architecture split, rollout timing, tag history and local cache before assigning severity. |
| Confirmed child manifest differs | Raw registry manifest and media type, node/runtime observation, release approval, registry write and deployment audit records | Preserve artifacts and timestamps, scope by the confirmed digest and coordinate a rollback to a known approved reference if required. |
| Missing image ID or pulling failure | Container state and reason, node events, kubelet/runtime logs and authorized registry access records | Check scheduling, registry reachability, authorization and retention. No image observation is a distinct outcome. |
| Digest matches but approval is uncertain | Release allowlist, signature or attestation and applicable verification policy | Verify the supply-chain authorization separately. A valid hash establishes byte identity. |

With authorized read access, record the Pod JSON and node metadata. Example names below are placeholders. Node details require separate permission to read Nodes.

```sh
kubectl -n training get pod finance-api-example -o json
kubectl get node example-node -o json
```

Capture `metadata.uid`, owner references, `spec.nodeName`, image references, and `status.containerStatuses` including name, `state`, `lastState`, `restartCount`, `containerID` and raw `imageID`. For init or ephemeral containers, use their own spec and status lists, and join entries by name. Associate the data with the observation time and the node’s OS, architecture and runtime version. Pod status describes the reported state and is not a full history of all instances. On authorized nodes or via the platform team, use CRI runtime inspection and vendor-specific content metadata to resolve the actual container’s manifest. Registry collection should preserve the **original response body bytes**, media type and repository, and any digest supplied by the registry. Pretty-printing a JSON manifest changes the bytes used in hashing. Kubernetes API audit data is available only if the policy and retention kept the relevant event and fields.

For detection, build the approved index-to-platform-manifest map from trusted release artifacts. Group the observed instances by cluster, Pod UID and container name. Use the actual container instance and node platform to compare the verified manifest digest against the right map entry. Route unknown or unmappable IDs for coverage review and confirmed mismatches for change and incident triage. A mutable tag can change through ordinary release promotion or unauthorized modification. Review registry write authorization and the deployment time window before attributing the cause. Even an approved manifest does not describe changes in the container’s writable layer or mounted data.

## Offline lab · compare the same release on two platforms

Download [review-image.py]({{ '/assets/labs/kubernetes-image-digest-evidence/review-image.py' | relative_url }}){: download="review-image.py"} and run it with Python 3.8+ in an authorized training directory. It builds small synthetic metadata objects, hashes the actual UTF-8 bytes with SHA-256 and compares eight cases. The objects have no executable payload and require no cluster, registry account or dependencies.

```sh
python3 review-image.py
```

| Case | Expected result | Evidence lesson |
|---|---|---|
| approved-amd64 / approved-arm64 | `match` | Two different child digests can belong to one approved index. |
| wrong-platform / resolved-later | `runtime-manifest-differs` | A manifest valid elsewhere in the index, or in a later release, can differ from the expected child for the current case. |
| config-only | `runtime-manifest-unresolved` | A config digest alone lacks the required manifest mapping. |
| no-matching-platform | `platform-missing-or-ambiguous` | The case has no uniquely selected child. |
| reformatted-index / reformatted-manifest | `index-digest-mismatch` / `manifest-bytes-mismatch` | The added newline preserves the JSON meaning but changes the raw digest. |

The first four lines print separate SHA-256 values for the index, two manifests and one config. If the command fails, check the filename and Python version. The script exits nonzero on an unexpected result. It deliberately requires one exact Linux platform match for this synthetic fixture. Production selection can use nested indexes, variants or additional platform constraints. Keep unclear cases for runtime-specific resolution.

**Validation scope** · The eight cases ran with Python 3.12 on cloud Linux using synthetic metadata and real hashing. Kubernetes, registry HTTP traffic, and production runtime behavior were reviewed in official documentation and were outside the executed lab.

## Check your reasoning

1. **Why does a pinned index lead to different digests on amd64 and arm64?** The index fixes the descriptor list. Each platform selects its own child manifest.
2. **What would make a raw `imageID` useful for a manifest comparison?** Establish which object the ID denotes through the matching container instance and runtime evidence. If the mapping is missing, record it as unresolved.
3. **Can a manifest match certify a safe publisher?** It confirms image identity against the comparison reference. Assess publisher authorization through independent signatures or provenance and the applicable release policy.

Finish when you can explain the eight results, list the evidence needed to match a container’s manifest to its approved platform, and state separately what verifies publisher authorization.

## Primary references

Reviewed December 7, 2026. Kubernetes behavior refers to the current upstream documentation and deployed release settings. OCI image and distribution references below are scoped to v1.1.1.

- Pull policy, mutable tags and multi-architecture images. [Kubernetes Images](https://kubernetes.io/docs/concepts/containers/images/)
- Pod spec and status, plus authorized runtime inspection guidance. [Kubernetes Pod API](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) · [Kubernetes crictl guide](https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/)
- Registry object kinds, exact bytes, platform matching and content exchange. [OCI image index](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md) · [OCI manifest](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md) · [OCI descriptor](https://github.com/opencontainers/image-spec/blob/v1.1.1/descriptor.md) · [OCI Distribution](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md)

## Continue learning

[OverlayFS and OCI Layer Evidence]({{ '/wiki/overlayfs-layer-evidence/' | relative_url }}) explains how a hidden path can coexist with bytes retained in an earlier image layer.
