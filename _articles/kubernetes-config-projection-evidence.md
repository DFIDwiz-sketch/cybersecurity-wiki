---
title: "Kubernetes ConfigMap and Secret Updates · From API to Application"
description: "Trace a configuration change through the kubelet, mounted path and running application, with eight verified filesystem observations."
category: cloud
tags: [Kubernetes, ConfigMap, Secrets, Linux, Cloud Security, Blue Team]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/kubernetes-config-projection-evidence/
---

A Kubernetes API request updates a ConfigMap. A new read of the mounted file returns the new setting, but one running replica keeps using the old behavior. Each observation can be correct. The API object, the volume view in the specified container and the configuration actually loaded by the app are separate checkpoints.

## 1. Identify what the workload consumes

A **ConfigMap** stores non-confidential configuration. A **Secret** stores sensitive values. Kubernetes can use either to supply files via a volume or to initialize a container's environment. The **kubelet** is the node agent that prepares and updates supported mounted volume contents for its Pods. **Projection** here means making keys from a Kubernetes object available as files. The **`subPath`** field mounts an individual path within a volume, such as one configuration file, at a specific location in a container.

| How the app gets a value | Expected behavior after the source object changes | Evidence to check |
| --- | --- | --- |
| ConfigMap or Secret as a regular directory mount | For mutable sources, the kubelet eventually updates the volume contents. A fresh open can see the new value once published. | Check the source, node sync, actual container and path, and whether the app reopens the file. |
| ConfigMap or Secret through `subPath` | The running container does not get automated updates through that mount. | Read the actual Pod's `volumeMounts`, not only a Deployment template or the source object. |
| Environment from `env.valueFrom` or `envFrom` | Values are injected when the container starts. A running process does not have its environment rewritten on object update. | Check the actual container start, Pod replacement or rollout, and the app's loaded state. |
| Directory mount, but the app holds a descriptor or caches configuration | The pathname can lead to a new file while the old open file or parsed configuration remains in use. | Separate each read of the pathname from the old open descriptor and from the app's parsed state. |

An immutable ConfigMap or Secret cannot have its data modified in place. A versioned replacement and an approved workload update give a traceable way to change the reference. If an immutable object is replaced under the same name, compare its UID and recreate affected Pods as needed. The Secret documentation cautions that existing Pods retain the old mount. Service-account token projection and external Secrets Store CSI drivers have their own lifecycles. This lesson covers built-in ConfigMap and Secret volume behavior in Kubernetes v1.36 and uses the v1.36.0 Linux implementation to explain the file view.

## 2. Walk an ordinary update

The following times and IDs are fictional. The workload is a report renderer, and the only value in the example is a non-sensitive format setting.

| UTC | Observation | What can be established |
| --- | --- | --- |
| 09:00:00 | A successful, non-dry-run update changes ConfigMap `reports/render-options` from format revision A to B. A subsequent read confirms the intended object and version. | The change reached the API object. It does not establish node or app state. |
| 09:00:04 | The previous value is still visible under the directory mount in Pod UID `P1`, container `renderer`. | Projection is asynchronous. Confirm that this is the right Pod and mount, and compare the expected sync and cache behavior. |
| 09:00:32 | A new open of the mounted path reads revision B. The process's reload telemetry still reports A. | The path has updated. Investigate whether the app cached a value or kept the old file open. |
| 09:00:40 | The renderer reports that a supported reload accepted revision B and a new report has B's expected format. | These observations support adoption for that container and test request. Check the other serving replicas before declaring rollout success. |

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-config-projection-en.svg' | relative_url }}" alt="The API object changes first. At the next successful projection the kubelet publishes a new directory target. A fresh open sees the new file, while an existing descriptor or parsed setting can stay old until the application reloads.">
  <figcaption>Confirm the API update, file projection and application reload independently. The diagram shows a normal directory mount.</figcaption>
</figure>

For mutable objects on this path, the documented refresh delay can include a kubelet sync period plus cache propagation delay. Watch is the documented default. TTL cache and direct API polling are other strategies under `configMapAndSecretChangeDetectionStrategy`. Check actual node configuration and health. A nominal interval is not a delivery guarantee during connectivity, permission or node failures.

On Linux, Kubernetes v1.36.0's **AtomicWriter** stages a new generation directory and switches its `..data` symlink by rename. For an existing key, the visible symlink can stay the same while its resolved file changes. A process that already opened the old file retains that file descriptor until it closes it. An app may also have copied the value into memory. If it watches for edits to a particular file, confirm how its watcher handles path replacement and app reload. This symlink mechanism describes the cited implementation. Do not assume the same on-disk layout for every operating system or storage driver.

## 3. Interpret drift and possible misuse

- **New API metadata without new effective settings.** A `resourceVersion` change can reflect metadata or other changes. It is an API observation, not a file generation identifier. Keep the UID and version alongside the source record. A server dry run can succeed without persisting data. For content changes, use approved release metadata or an application generation label, rather than treating a changed version as proof of a changed value.
- **Unexpected configuration change.** A principal with write access to a ConfigMap or Secret can affect applications consuming it. Unexpected configuration can direct traffic to an unapproved destination, disable an intended control or break authentication. Establish which update succeeded, whether it was authorized and which replicas actually used it. Consider a controller reconcile, a legitimate rotation or a failed reload before assigning intent.
- **Old and new replicas coexist.** Different mounts, node sync times, Pod identity changes and failed reloads can leave mixed behavior. Check the routing path and the exact serving replica. A ready Pod or completed rollout does not establish which configuration it loaded unless the check tests that setting or otherwise exposes a trustworthy generation.
- **Sensitive values need different handling.** A Secret's base64 representation is not encryption. Do not dump Secret manifests, values, process environments or hashes of low-entropy secrets for routine triage. Prefer sanitized generation IDs or provider version metadata. Limit Secret read/write privileges, including indirect exposure through Pod creation permissions.

## 4. Collect, detect and respond

1. **Trace the API write.** In an authorized cluster with audit delivery and retention for the resource, find the namespace, object kind/name, verb, requester, `auditID`, timestamps, `stage` and `responseStatus.code`. Compare a successful `ResponseComplete` event with the desired object and approved change. Check for dry run where indicated in the request. The `Metadata` audit level records which request occurred without capturing request and response bodies. Verify rule ordering, and keep Secret values out of audit collection. Correlate the event with controller or GitOps history and confirmed source UID/version.
2. **Identify the consumer.** Inspect the actual Pod UID, node, container name and container start or restart information, source reference, selected keys and mount paths, `subPath` or `subPathExpr`, and any environment references. Compare the running spec with its owning controller. Check relevant Pod Events and available kubelet diagnostics for mount, object fetch or sync failures. Events are observations with limited retention, not a complete history. No recent Event is insufficient to prove successful projection.
3. **Measure what the app used.** With owner approval, collect metadata of an existing mounted path in the right container, for example its target generation or inode where supported. Capture the application's sanitized loaded revision, reload result or an authorized probe of expected behavior. Inspect every affected serving replica and track time between source change, file update and successful reload. Avoid granting new Secret read or container execution rights just to check content.
4. **Apply and verify the correction.** Follow the application owner's reload or managed rollout process for the observed consumption method. For an unauthorized change, preserve evidence, restore approved configuration and investigate the writer's permissions and affected replicas. If a credential was exposed, coordinate replacement and revocation with its issuer as well as workload adoption. Changing the Kubernetes object alone does not revoke a credential at its issuer. Verify that old replicas have stopped serving or that all of them use the intended generation.

## 5. Authorized offline filesystem lab

Download the <a href="{{ '/assets/labs/review-config-projection.py' | relative_url }}" download>Python lab file</a> and run it on an owned Linux system with Python 3.10+ and a writable temporary filesystem that supports symlinks and atomic rename. It creates harmless revision-marker files in its own temporary directory, replaces one symlink and observes an already-open descriptor. It makes no cluster or network calls and uses no credentials or root privileges.

```bash
python3 review-config-projection.py
```

| Output | Expected result | What it demonstrates |
| --- | --- | --- |
| `stable visible symlink` / `new generation link` | `..data/revision.txt` / `generation-b` | The visible link can stay identical while its target generation changes. |
| `new pathname read` / `held descriptor` | `revision-b` / `revision-a` | A fresh open and an earlier descriptor can see different files even after removal of the obsolete fixture. |
| `application before reload` / `application after reload` | `revision-a` / `revision-b` | The model app's loaded setting changes on explicit reread. |

Expect `8/8 controls passed.` Failures report the expected value and exit nonzero. If symlink creation or replacement fails, check that the temporary filesystem supports both and use the unmodified script. To verify that reload is a separate checkpoint, remove only the second `loaded_revision = read(visible)` assignment in a copy. The last control will fail while the pathname still reads revision B.

The file operations ran with Python 3.12.16 on Linux 6.18.64. The app state is modeled by a variable. Kubelet, Pod mounts, Secrets, `subPath` and environment injection were verified through source and documentation review without a running Kubernetes cluster.

## 6. Check your understanding

1. **The API object has a new version. Which replicas have adopted it?** None can be confirmed from that record alone. Check their actual mount or environment and the application's reported or observed behavior.
2. **The directory path gives B, but an earlier descriptor gives A. Is the kubelet update missing?** The path is already resolving to the new generation. Check the app's file reuse or reload logic.
3. **Would an existing `subPath` or environment value update simply by waiting?** These forms do not have that automatic refresh behavior. Use a supported workload update and verify the resulting container.
4. **The app has loaded a replacement credential. Does the old one still work?** Adoption alone does not answer that. Check the issuer's revocation or expiry and verify denial in the authorized scope.

Finish when you can map one workload's source, projection and loaded setting to three distinct observations. Continue with [Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}), [watch continuity]({{ '/wiki/kubernetes-watch-continuity-evidence/' | relative_url }}) and [Linux open-file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-13. Kubernetes behavior is scoped to documentation for v1.36 and the v1.36.0 upstream source where noted.

- [Kubernetes v1.36 · ConfigMaps](https://v1-36.docs.kubernetes.io/docs/concepts/configuration/configmap/) and [Secrets](https://v1-36.docs.kubernetes.io/docs/concepts/configuration/secret/), covering mounted updates, cache strategies, immutable objects and `subPath`.
- [Kubernetes v1.36 · Updating configuration via a ConfigMap](https://v1-36.docs.kubernetes.io/docs/tutorials/configuration/updating-configuration-via-a-configmap/), showing update behavior for file and environment consumers.
- [Kubernetes v1.36.0 · AtomicWriter source](https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/volume/util/atomic_writer.go), documenting the generation switch.
- [Kubernetes v1.36 · Auditing](https://v1-36.docs.kubernetes.io/docs/tasks/debug/debug-cluster/audit/) and [Good practices for Kubernetes Secrets](https://v1-36.docs.kubernetes.io/docs/concepts/security/secrets-good-practices/), for audit levels, least privilege and handling sensitive data.
