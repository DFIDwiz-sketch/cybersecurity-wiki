---
title: "systemd Socket Activation · Trace the Listener and the Worker"
description: "Explain why a socket can listen before a service starts, map the descriptor handoff, and verify two activation modes on loopback."
category: dfir
tags: [Linux, systemd, Socket Activation, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/systemd-socket-activation-evidence/
---

A Linux host is listening on TCP port 8080, yet the application service is inactive. With socket activation, this can be normal. Identify what holds the listener, which unit handles connections, and what the worker did after activation before deciding whether exposure was expected.

## 1. Separate the listener from the program

A **listening socket** receives incoming connection attempts. For a stream socket such as TCP, accepting a connection yields another socket associated with that connection. A **file descriptor** (FD) is the number a process uses to refer to an open object. Two processes can hold descriptors that refer to the same kernel socket. A process may also keep the same PID across `exec` while its executable changes.

Under **socket activation**, the systemd manager can set up the listener described by a `.socket` unit and start a `.service` upon incoming activity. The bind address, manager scope and namespace govern where the listener exists. The unit-to-service mapping describes which program is supposed to handle activity. The application's readiness and successful request handling require separate evidence. For Linux socket and inode basics, see [map a connection to a process]({{ '/wiki/linux-socket-scope-evidence/' | relative_url }}).

| Stream mode | What the worker receives | Unit and runtime evidence |
| --- | --- | --- |
| `Accept=no` | A listening FD. The service accepts connections itself. | Normally `name.service` for `name.socket`, with `Service=` available to select another unit. A running service can handle multiple connections. |
| `Accept=yes` | A connected FD for one accepted stream. | A service instance from a template such as `name@.service` can be created per connection. The manager holds the listener. |

The native descriptor convention starts at FD 3 and uses `LISTEN_PID` and `LISTEN_FDS` to describe the handoff. Applications commonly consume these through `sd_listen_fds()`. An inetd-style service can receive the connection on standard input/output when configured for that arrangement. The table and lab focus on stream sockets and native FD passing.

## 2. Follow an expected activation

On a fictional inventory host, `reports.socket` is listening on `127.0.0.1:8080`. It has `Accept=no` and activates `reports.service`. The manager holds the listener while the service is inactive. An approved local health check connects and triggers the service. The service receives the listener and accepts the connection. A completed application check establishes that a response was handled. A listening socket or successful TCP handshake alone leaves that question open.

<figure>
  <img src="{{ '/assets/diagrams/systemd-socket-activation-en.svg' | relative_url }}" alt="The manager holds a listening socket before traffic. With Accept=no it passes the listener to one service. With Accept=yes the manager accepts the connection and passes the connected socket to a service instance.">
  <figcaption>Two handoff paths for stream sockets. The descriptor type determines who accepts the connection.</figcaption>
</figure>

If `.socket` remains listening while the service stops, later traffic can activate the service again subject to unit state and applicable limits. If collection shows `PrivateNetwork=yes` on a service, an inherited listener may still belong to the manager's network namespace. Establish the socket's namespace and bind address independently from the worker's namespace. For example, a listener bound to loopback is directly reachable only in that network namespace, though a proxy could make its application reachable through another path.

## 3. Collect and correlate on an authorized Linux host

| Observation | Read-only evidence | Interpretation |
| --- | --- | --- |
| Unit-to-service mapping | `systemctl list-sockets --all`, socket and service configuration, loaded unit state | Identifies the configured listener and activation target in that manager. |
| Actual listener and holder | `ss -lntp`, `ss -lxnp`, readable `/proc/PID/fd` links | Identifies sockets and visible holders at collection time. Record namespace, boot and process start context. |
| Worker activation and handling | Journal by boot/unit, service invocation context and application request result | Distinguishes an activation attempt from a successful response. |

For a system manager with the fictional unit names above, start with these read-only commands. Replace the names with observed units, including the instance name if applicable. For a user manager use `systemctl --user` and the corresponding user journal, where available. Permissions and namespace visibility affect process names and log access. Use `ss -lntp` for TCP or `ss -lxnp` for listening Unix sockets.

```sh
systemctl list-sockets --all
systemctl cat reports.socket reports.service
systemctl show -p ActiveState -p SubState -p Triggers reports.socket
systemctl show -p ActiveState -p MainPID -p InvocationID reports.service
ss -lntp
journalctl -b -u reports.socket -u reports.service --no-pager
```

`systemctl cat` shows backing files and drop-ins. After a pending config change, use manager state and listener evidence to check what is loaded and bound, and preserve the corresponding files and provenance. The socket listing is scoped to the queried manager's loaded units and is intended for human review. Missing process detail from `ss` can reflect permissions. A present socket inode is a snapshot in context, so use timestamps and boot/namespace identifiers when joining older evidence. The journal may omit historical entries due to retention, access or collection settings. Use [service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }}) to distinguish worker runs.

## 4. Investigate unusual activation and bound exposure

An unauthorized unit or drop-in may change a bind address or choose an unexpected handler. Activation only on traffic can leave an idle investigation with a listener and no suspicious workload process. Review package and deployment provenance, the unit and drop-in paths, the configured executable, file owner and modification context. A legitimate package can use this design. Compare approved bind addresses and socket-to-worker mappings with observed changes before labeling a finding.

Collect UTC times, boot ID, manager and namespace scope, loaded unit state, filenames or hashes, listener tuple/inode and visible FDs, process start information and the associated journal. Correlate listener changes or unexpected worker invocations with deployment and process-execution evidence. An unknown listener is a triage lead. Verify actual reachability from the appropriate network vantage point and preserve application request outcomes where available. A listener on a broader interface increases potential exposure, but routing, filtering and application controls still matter.

If the route or handler is unauthorized, preserve the evidence first and apply containment under the incident process. Consider both units and other paths or dependencies that can start the service. Stopping just the worker can leave its activation path available. Confirm the resulting listener and service state and verify closure from the relevant authorized observation point.

## 5. Run the loopback lab

Download [systemd_socket_activation_lab.py]({{ '/assets/labs/systemd_socket_activation_lab.py' | relative_url }}) and run it on an authorized Linux host with Python 3, `systemd-socket-activate`, readable procfs for its own processes and permission to open a loopback listener.

```sh
python3 systemd_socket_activation_lab.py
```

The script creates a listener at `127.0.0.1` on an OS-assigned port. A short-lived helper passes FD 3 to the actual upstream test launcher, which waits for traffic and starts a small Python worker. In each mode the script verifies the launcher's executable and listener FD before the first connection, then checks the worker PID and descriptor type across two requests. It starts no system or user units and cleans up its processes and temporary logs.

| Mode | Expected observation |
| --- | --- |
| Shared listener | The same worker PID handles both exchanges and reports the original listening socket inode after the launcher executes the worker. |
| Per connection | The launcher keeps the original listener. Two worker PIDs report connected sockets distinct from the listener. |

Expect `2 modes, 4 exchanges passed.` If the tool is missing, check `systemd-socket-activate --version`. If startup fails, check loopback and access to the script's own processes under `/proc`. If an exchange times out, inspect the error and the launcher output printed by the script. Do not substitute an externally bound address. This lab ran on Linux with systemd 257.13 and Python 3.12.16. The systemd manager and journal commands were reviewed against version 262 documentation. The lab verifies descriptor handoff through the test launcher, not a live PID 1 unit or a production service.

## 6. Check your understanding

1. **The service is inactive but the port is open. What do you check?** Find the listener and the manager's socket-to-service mapping, then check unit state and logs.
2. **Why does the per-connection worker not show the original listener?** The activator accepted the connection and handed off the connected socket.
3. **Does a successful TCP handshake prove that a request succeeded?** No. Check the relevant worker invocation and application response.

Complete the chapter when you can explain both descriptor handoffs, run all four exchanges and state separately what the live socket, manager state and application logs establish.

## Official references

Reviewed 2026-12-03. The upstream manual reviewed is systemd version 262. Match behavior and diagnostic options to the distribution build in your investigation.

- [systemd.socket · socket units and Accept=](https://www.freedesktop.org/software/systemd/man/262/systemd.socket.html)
- [systemd-socket-activate · test launcher](https://www.freedesktop.org/software/systemd/man/262/systemd-socket-activate.html)
- [sd_listen_fds · descriptor convention](https://www.freedesktop.org/software/systemd/man/262/sd_listen_fds.html)
- [systemctl · unit introspection](https://www.freedesktop.org/software/systemd/man/262/systemctl.html) and [journalctl · journal filters](https://www.freedesktop.org/software/systemd/man/262/journalctl.html)

Previous · [Linux socket and process evidence]({{ '/wiki/linux-socket-scope-evidence/' | relative_url }})  
Next · [systemd service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }})
