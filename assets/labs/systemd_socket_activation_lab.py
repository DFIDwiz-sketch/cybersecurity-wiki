"""Observe systemd-socket-activate on disposable IPv4 loopback sockets."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def reply(connection, listener, passed_fd):
    connection.settimeout(3)
    with connection.makefile("rb") as stream:
        require(stream.readline(16) == b"check\n", "unexpected request")
    payload = {
        "pid": os.getpid(),
        "listening_fd": listener,
        "passed_fd": os.readlink(f"/proc/self/fd/{passed_fd}"),
    }
    connection.sendall(json.dumps(payload).encode() + b"\n")


def worker():
    require(os.environ.get("LISTEN_PID") == str(os.getpid()), "LISTEN_PID mismatch")
    require(os.environ.get("LISTEN_FDS") == "1", "expected exactly one inherited FD")
    with socket.socket(fileno=3) as inherited:
        listening = bool(inherited.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
        if listening:
            inherited.settimeout(3)
            for _ in range(2):
                connection, _ = inherited.accept()
                with connection:
                    reply(connection, listening, inherited.fileno())
        else:
            reply(inherited, listening, inherited.fileno())


def initial_listener(process, listener, activator):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline and process.poll() is None:
        try:
            executable = Path(os.readlink(f"/proc/{process.pid}/exe")).resolve()
            target = os.readlink(f"/proc/{process.pid}/fd/3")
        except FileNotFoundError:
            pass
        else:
            if executable == activator and target == listener:
                return
        time.sleep(0.02)
    raise RuntimeError("activator did not expose its listener in procfs")


def exchange(address):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(4)
        client.connect(address)
        client.sendall(b"check\n")
        with client.makefile("rb") as stream:
            return json.loads(stream.readline(1024))


def launch_with_listener(activator, fd, mode):
    descriptor = int(fd)
    if descriptor != 3:
        os.dup2(descriptor, 3)
        os.close(descriptor)
    os.set_inheritable(3, True)
    os.environ["LISTEN_PID"] = str(os.getpid())
    os.environ["LISTEN_FDS"] = "1"
    extra = ["--accept"] if mode == "per-connection" else []
    os.execv(activator, [activator, *extra, sys.executable,
                         str(Path(__file__).resolve()), "--worker"])


def check_mode(activator, directory, per_connection):
    mode = "per-connection" if per_connection else "shared-listener"
    env = os.environ.copy()
    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        env.pop(name, None)
    log_path = directory / f"{mode}.log"
    with log_path.open("wb") as log:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bound:
            bound.bind(("127.0.0.1", 0))
            bound.listen(4)
            address = bound.getsockname()
            fd = bound.fileno()
            listener = os.readlink(f"/proc/self/fd/{fd}")
            process = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--launch",
                 str(activator), str(fd), mode],
                pass_fds=(fd,), stdout=log, stderr=log, env=env, start_new_session=True,
            )
        try:
            initial_listener(process, listener, activator)
            print(f"{mode}: listener {listener} held by activator before client")
            first, second = exchange(address), exchange(address)
            print(f"{mode}: {first} / {second}")
            if per_connection:
                require(not first["listening_fd"] and not second["listening_fd"],
                        "expected connected sockets")
                require(first["pid"] != second["pid"], "expected two worker processes")
                require(all(x["passed_fd"] != listener for x in (first, second)),
                        "a worker unexpectedly received the listener")
                require(os.readlink(f"/proc/{process.pid}/fd/3") == listener,
                        "activator no longer holds the original listener")
            else:
                require(all(x["listening_fd"] and x["passed_fd"] == listener
                            for x in (first, second)), "expected the original listener")
                require(first["pid"] == second["pid"] == process.pid,
                        "expected one worker after launcher exec")
                require(process.wait(timeout=4) == 0, "worker did not exit cleanly")
            print(f"PASS {mode}")
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"{mode}: {error}\n{log_path.read_text(errors='replace')}") from error
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=4)


def main():
    binary = shutil.which("systemd-socket-activate")
    if not binary:
        raise SystemExit("systemd-socket-activate is required on PATH.")
    require(sys.platform == "linux" and Path("/proc/self/fd").exists(),
            "Linux with readable procfs is required")
    activator = Path(binary).resolve()
    version = subprocess.check_output([str(activator), "--version"], text=True)
    print(version.splitlines()[0])
    with tempfile.TemporaryDirectory(prefix="socket-fd-", dir="/tmp") as tmp:
        check_mode(activator, Path(tmp), per_connection=False)
        check_mode(activator, Path(tmp), per_connection=True)
    print("2 modes, 4 exchanges passed.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    elif len(sys.argv) == 5 and sys.argv[1] == "--launch":
        launch_with_listener(*sys.argv[2:])
    else:
        main()
