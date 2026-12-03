---
title: "Linux Unix Socket Peer Credentials · SO_PEERCRED"
description: "Read kernel-supplied peer credentials, separate them from application claims, and verify authorization with four local controls."
category: dfir
tags: [Linux, Unix Sockets, Authentication, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/linux-unix-peer-credentials-evidence/
---

A local service log shows `label=administrator` next to a denied request. Does that label identify the caller? First find out who supplied it. Linux can report peer credentials for certain Unix-domain sockets. The application still decides which operations the peer may perform. Read [Linux socket evidence]({{ '/wiki/linux-socket-scope-evidence/' | relative_url }}) for the related task of identifying a process that currently holds a socket.

## 1. Three facts to establish

A **Unix-domain socket** (`AF_UNIX`) exchanges data within one machine. A **pathname socket** is reached through a filesystem path. An **abstract address** starts with a zero byte on Linux and uses a kernel namespace. A **socket pair** consists of two connected endpoints created together without a pathname. A **file descriptor (FD)** is the process-local handle used to operate on an endpoint.

For a connected Unix stream socket, `getsockopt(SOL_SOCKET, SO_PEERCRED)` returns kernel-supplied peer credentials, exposed as PID, UID and GID. They reflect credentials associated with connection setup. On the accepted socket, the server sees the connecting peer's snapshot. On the client, the listening peer's snapshot can describe the process and credentials at `listen()`. On a pair, the snapshot is from `socketpair()`. The documented option also covers Unix datagram pairs created with `socketpair()`.

**Authentication** establishes an identity for a security decision. **Authorization** determines whether that identity may perform a particular operation. A request field such as `label=administrator` is application data. The service can authenticate the connection with kernel evidence and then apply an explicit rule to the requested operation.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-unix-peer-credentials-en.svg' | relative_url }}" width="360" height="336" alt="The client reaches a local socket. The service reads the kernel peer snapshot, combines it with the requested operation and records allow or deny.">
  <figcaption>Figure 1. Keep socket reachability, the credential snapshot and the authorization decision as separate evidence.</figcaption>
</figure>

## 2. Compare the available evidence

| Signal | What it supports | What else to check |
| --- | --- | --- |
| Path, owner, mode and directory access | Whether a process could reach a pathname socket under Linux filesystem controls | Parent directory search permissions, socket access, mount view and security labels |
| Abstract socket address | Identification within the relevant Linux network namespace | Effective service policy and namespace scope. Filesystem modes do not apply to abstract addresses |
| `SO_PEERCRED` on a connected socket | Kernel-supplied credentials at the relevant setup call | Observer namespaces, capture time and policy evaluated by the service |
| `SO_PASSCRED` with `SCM_CREDENTIALS` | Linux ancillary credential data associated with received messages when configured | The API, socket type and message-handling path that supplied the data |
| Request label or account string | A claim present in the payload | A trusted identity binding before using it in a decision |
| Service allow/deny record | The application's authorization decision | Audit whether the operation ran or changed state through a result record |

On Linux, connecting to a pathname stream socket requires write permission on the socket, in addition to the usual access needed to traverse the path. Keep operating-system differences in mind. A pathname present in one container's filesystem can identify a host service if deliberately mounted there. Check the mount view. A PID or UID observed inside one namespace may have a different meaning in another, so record the collector's scope. The single GID in `SO_PEERCRED` does not describe supplementary groups.

## 3. Walk through a normal request and an investigation

**Fictional normal case.** A status collector reaches `/run/example/status.sock`. The service records source UID 1205, operation `read-status`, policy version 4 and `decision=allow`. A separate completion record with the same request ID reports a successful read. The socket permissions explain why the connection was possible, the policy explains the decision and the completion record gives the result.

**Fictional investigation.** A service receives a request labelled `administrator` from an unexpected UID. Record the kernel UID, the operation, the decision and service instance before assessing impact. Trusting the payload label creates an authorization flaw. Exposure through an unexpected mount or a broader group can also expand which local processes can reach the listener. A denied request establishes the policy decision at that point. A confirmed state change requires result evidence, and the claimed label gives no reliable actor attribution.

A snapshot also has limits over time. A connected descriptor can outlive its initiating process or be retained by another holder. A PID can be reused. Treat the snapshot as evidence about connection setup. Use request-time service records and process observations to investigate later activity. [systemd socket activation]({{ '/wiki/systemd-socket-activation-evidence/' | relative_url }}) explains why listener and worker can be different processes.

## 4. Collect, detect and respond

1. Start at the service. Preserve timestamps, instance, socket address type, connection or request ID, credential source, peer tuple, operation, policy version, decision and outcome where available. Minimize sensitive payload collection. A network TAP does not observe ordinary `AF_UNIX` traffic.
2. On the authorized Linux host, `ss -xapn` can list Unix sockets and show process information where visible. Collect in the appropriate namespace with sufficient access. For a pathname, `stat -- /run/example/status.sock` illustrates a read-only metadata check using an example path. Record path ownership and parent directory access separately.
3. Compare the expected client UID, operation and mount scope with service and deployment records. Correlate a PID with host identity, boot and process start time before trusting a later PID lookup. Process listings show current holders. Preserve event-time telemetry for historical attribution. Treat repeated denials and newly reachable control sockets as investigation leads.
4. If a socket is reachable from the wrong boundary, preserve its metadata and relevant service logs. Use the service's authorized configuration to restrict reachability and operation permissions, then verify one expected allow and one expected deny. Confirm the service result separately when the operation could change state.

## 5. Local lab

On an authorized Linux machine with Python 3, download [unix_peercred_lab.py]({{ '/assets/labs/unix_peercred_lab.py' | relative_url }}) and run commands in a regular shell.

```bash
python3 unix_peercred_lab.py
```

The script creates unnamed stream socket pairs within one process and queries the real kernel. The application rules and message labels are fictional. It never restarts a service, writes a socket path or changes UID.

| Request | Configured access | Expected |
| --- | --- | --- |
| `observer`, `read-status` | Current UID and read operation | ALLOW |
| `administrator`, `read-status` | Same kernel UID and same operation | ALLOW |
| `administrator`, `restart-service` | Same UID, operation outside the rule | DENY |
| `observer`, `read-status` | Policy selects a different UID | DENY |

Expect `4 AF_UNIX peer credential cases passed`. These cases passed on Linux 6.18.64 with Python 3.12.16. If socket creation is denied, check whether the runtime permits `socketpair()`. PID and UID values vary by host. The lab checks matching credentials on both endpoints created by the same process. Pathname listener creation was blocked by the cloud execution environment. Cross-process connections, namespace behavior and the `ss` example are covered through documentation.

## 6. Knowledge check

1. **The payload claims administrator but the kernel UID is a worker. Which value identifies the peer?** The peer snapshot is kernel evidence about setup. The label is a payload claim. Use the applicable policy to decide the operation.
2. **Can an abstract socket be restricted with a pathname file mode?** Abstract addresses have no filesystem permission bits for access control. Check service authorization and namespace reachability.
3. **Does a historical snapshot PID prove who issued a later request?** Check request-time service records, descriptor holders and process lifetime evidence.

**Completion criteria.** Explain the four lab decisions, the source of each identity field, and the difference between reaching a socket and changing service state. Identify two additional records you would preserve for an unexpected allowed operation.

## Official references

Reviewed 2026-12-03. The Linux userspace interface references are Linux-specific. The `unix(7)` page is from man-pages 6.19. The runtime versions tested are listed in the lab.

- [Linux man-pages · unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html), [socketpair(2)](https://man7.org/linux/man-pages/man2/socketpair.2.html).
- [Linux man-pages · network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html), [PID namespaces](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html), [user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html).
- [iproute2 · ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html), [Python 3.12 socket library](https://docs.python.org/3.12/library/socket.html).
