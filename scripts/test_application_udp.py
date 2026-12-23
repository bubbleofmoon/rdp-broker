#!/usr/bin/env python3
"""Run the four peer combinations on isolated IPv4 loopback using one old link."""

import contextlib
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time


LOOP = "127.0.0.1"


def free_address():
    with socket.socket() as sock:
        sock.bind((LOOP, 0))
        return f"{LOOP}:{sock.getsockname()[1]}"


def read_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        data = sock.recv(n - len(out))
        if not data:
            raise RuntimeError("early end of SOCKS reply")
        out.extend(data)
    return bytes(out)


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def request(client, command, port=0):
    ctl = socket.create_connection(client, 4)
    try:
        ctl.settimeout(10)
        ctl.sendall(bytes([5, 1, 0]))
        check(read_exact(ctl, 2) == bytes([5, 0]), "SOCKS negotiation failed")
        ctl.sendall(bytes([5, command, 0, 1]) + socket.inet_aton(LOOP) + struct.pack("!H", port))
        rep = read_exact(ctl, 10)
        check(rep[0] == 5 and rep[2:4] == bytes([0, 1]), "bad reply format")
        return ctl, rep[1], (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:], "big"))
    except BaseException:
        ctl.close()
        raise


@contextlib.contextmanager
def running(argv, address, home, env):
    with subprocess.Popen(argv, cwd=home, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                check(proc.poll() is None, "test process stopped before listening")
                try:
                    with socket.create_connection(address, 0.25):
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                raise RuntimeError("no listener")
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def exercise(client, expect_udp):
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((LOOP, 0))
        tcp.listen(1)
        tcp.settimeout(6)
        udp.bind((LOOP, 0))
        udp.settimeout(6)
        conn, status, _ = request(client, 1, tcp.getsockname()[1])
        with conn:
            check(status == 0, "TCP was refused")
            target, _ = tcp.accept()
            with target:
                target.settimeout(6)
                conn.sendall(b"before")
                check(read_exact(target, 6) == b"before", "TCP request lost")
                control, code, relay = request(client, 3)
                with control:
                    if expect_udp:
                        check(code == 0 and relay[0] == LOOP and relay[1], "UDP unavailable")
                        with socket.socket(type=socket.SOCK_DGRAM) as app:
                            app.settimeout(6)
                            header = bytes([0, 0, 0, 1]) + socket.inet_aton(LOOP)
                            header += struct.pack("!H", udp.getsockname()[1])
                            for size in [1, 0, 1232, 40000]:
                                payload = secrets.token_bytes(size)
                                app.sendto(header + payload, relay)
                                data, src = udp.recvfrom(65535)
                                check(data == payload, "wrong datagram")
                                udp.sendto(data, src)
                                data, src = app.recvfrom(65535)
                                check(data == header + payload and src == relay, "wrong UDP reply")
                    else:
                        check(code == 7, "legacy pair must explicitly reject UDP")
                target.sendall(b"after")
                check(read_exact(conn, 5) == b"after", "TCP did not survive the UDP request")


def main():
    if len(sys.argv) != 3 and not (len(sys.argv) == 4 and sys.argv[3] == "--previous-has-udp"):
        raise SystemExit("usage: test_application_udp.py OLD CANDIDATE [--previous-has-udp]")
    old, new = [str(Path(arg).resolve(strict=True)) for arg in sys.argv[1:3]]
    previous_has_udp = len(sys.argv) == 4
    check(old != new, "expected separate builds")
    env = {k: v for k, v in os.environ.items() if not k.startswith("RDP_BROKER_")}
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        env.update(HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp)
        server_env = dict(env, RDP_BROKER_PSK=secrets.token_urlsafe(32))
        address = free_address()
        link = home / "private.link"
        with link.open("xb") as out:
            subprocess.run([old, "server", "-print-link", address], stdout=out,
                           env=server_env, cwd=tmp, check=True, timeout=15)
        for server in [old, new]:
            args = [server, "server", "-listen", address, "-tui=off", "-allow-private",
                    "-replay-file=", "-fallback=", "-no-update-check"]
            with running(args, (LOOP, int(address.split(":")[1])), home, server_env):
                for client in [old, new]:
                    local = free_address()
                    endpoint = (LOOP, int(local.split(":")[1]))
                    args = [client, "client", "-tui=off", "-socks", local, "-pool", "1",
                            "-link-file", str(link), "-no-update-check"]
                    supported = previous_has_udp or client == server == new
                    with running(args, endpoint, home, env):
                        exercise(endpoint, supported)
                    print("PASS client=%s server=%s TCP=ok UDP=%s" %
                          ("candidate" if client == new else "old", "candidate" if server == new else "old",
                           "ok" if supported else "rejected"))


if __name__ == "__main__":
    main()
