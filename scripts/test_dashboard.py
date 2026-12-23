"""PTY smoke tests for the first-run and attached dashboards."""

import base64
import fcntl
import json
import os
from pathlib import Path
import pty
import plistlib
import select
import signal
import shutil
import socket
import struct
import subprocess
import sys
import termios
import time


binary, root = sys.argv[1], Path(sys.argv[2])
config = (Path.home() / ".config" if sys.platform == "darwin" else Path(os.environ["XDG_CONFIG_HOME"])) / "rdp-broker"
secret = "ui-test-secret-237"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def address(port):
    return "127.0.0.1:" + str(port)


def wait_for(path):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        if path.is_file() and path.stat().st_size:
            return
        time.sleep(0.02)
    raise AssertionError(f"no {path.name}")


class Dashboard:
    def __init__(self, *args, rows=32, cols=112):
        self.args = args
        self.rows, self.cols = rows, cols

    def __enter__(self):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(TERM="xterm-256color", COLORFGBG="15;0")
            os.execv(binary, [binary, *self.args])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", self.rows, self.cols, 0, 0))
        self.seen = b""
        return self

    def send(self, data):
        os.write(self.fd, data)

    def click(self, col, row):
        # SGR terminal mouse coordinates are one-based. The release must
        # not select a second action on the newly opened page.
        self.send(f"\x1b[<0;{col};{row}M\x1b[<0;{col};{row}m".encode())

    def wait(self, marker):
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if marker in self.seen:
                self.seen = self.seen.split(marker, 1)[1]
                return
            if select.select([self.fd], [], [], 0.25)[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    break
                if b"\x1b]11;?" in data:
                    self.send(b"\x1b]11;rgb:0000/0000/0000\x1b\\")
                if b"\x1b[6n" in data:
                    self.send(b"\x1b[1;1R")
                self.seen += data
                assert secret.encode() not in self.seen, "link visible on terminal"
        raise AssertionError(f"missing dashboard text {marker!r}")

    def __exit__(self, error, *_):
        try:
            if not error:
                self.send(b"q")
                self.wait(b"\x1b[?1006l")
            until = time.monotonic() + 4
            while not error and time.monotonic() < until:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    assert status == 0, f"dashboard exited with {status}"
                    return
                time.sleep(0.05)
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
            if not error:
                raise AssertionError("dashboard did not exit on q")
        finally:
            os.close(self.fd)


def recv(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        assert chunk, "unexpected end of stream"
        data += chunk
    return data


def roundtrip(port):
    with socket.socket() as origin:
        origin.bind(("127.0.0.1", 0))
        origin.settimeout(5)
        origin.listen()
        with socket.create_connection(("127.0.0.1", port), 5) as local:
            local.sendall(b"\x05\x01\x00")
            assert recv(local, 2) == b"\x05\x00"
            local.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin.getsockname()[1]))
            assert recv(local, 10)[:2] == b"\x05\x00"
            peer, _ = origin.accept()
            with peer:
                peer.settimeout(5)
                peer.sendall(b"roundtrip")
                assert recv(local, 9) == b"roundtrip"
                local.sendall(b"response")
                assert recv(peer, 8) == b"response"


def exercise_mac():
    # This intentionally uses real launchd only in a fresh hosted Mac.
    # Do not replace an existing plist, job or profile.
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("requires a disposable GitHub-hosted Mac")
    label = "com.bubbleofmoon.rdp-broker-client"
    domain = f"gui/{os.getuid()}"
    job = domain + "/" + label
    plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
    runtime = Path.home() / "Library/Application Support/rdp-broker/client-daemon.json"

    def ctl(*args):
        return subprocess.run(["/bin/launchctl", *args], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=8).returncode

    if any(p.exists() or p.is_symlink() for p in (plist, config, runtime.parent)):
        raise RuntimeError("existing profile")
    if ctl("print", domain) != 0 or ctl("print", job) not in (3, 113):
        raise RuntimeError("requires a clean GUI domain")
    try:
        assert b"disabled" in subprocess.check_output([binary, "-autostart=status"])
        subprocess.run([binary, "-autostart=on", "-socks", address(port), "-pool", "8"],
                       env=dict(os.environ, RDP_BROKER_LINK=link), stdout=subprocess.DEVNULL,
                       check=True, timeout=15)
        agent = plistlib.loads(plist.read_bytes())
        assert agent["Label"] == label and agent["ProgramArguments"][0] == binary
        assert "8" in agent["ProgramArguments"] and secret.encode() not in plist.read_bytes()
        assert not runtime.exists(), "registering login must not start a second process"
        assert b"enabled" in subprocess.check_output([binary, "-autostart=status"])
        subprocess.run([binary, "-autostart=start", "-socks", address(port), "-pool", "8"],
                       stdout=subprocess.DEVNULL, check=True, timeout=15)
        wait_for(runtime)
        pid = json.loads(runtime.read_bytes())["pid"]
        assert ctl("print", job) == 0
        with Dashboard() as ui:
            ui.wait(b"[,] settings")
            roundtrip(port)
        assert json.loads(runtime.read_bytes())["pid"] == pid, "q must only detach"
        roundtrip(port)
        subprocess.run([binary, "uninstall", "--yes"], check=True, timeout=30)
        assert not runtime.exists() and not plist.exists() and not Path(binary).exists()
        assert not (config / "client.link").exists()
        assert ctl("print", job) in (3, 113)
        print("PASS Mac login opt-in, real launchd, attach, detach, data transfer and removal")
    finally:
        if plist.exists() and plistlib.loads(plist.read_bytes())["ProgramArguments"][0] == binary:
            ctl("bootout", job)


def exercise():
    with Dashboard() as ui:
        ui.wait(b"\x1b[?1006h")
        ui.wait(b"Import a connection link")
        ui.send(b"\x1b[200~" + link.encode() + b"\x1b[201~")
        ui.wait(b"hidden")
        # Select pool limit 16 and a one-hour idle interval using the form.
        ui.send(b"\t" + str(port).encode() + b"\t16\t\x1b[C\r")
        ui.wait(b"Pool limit 16")
        ui.wait(b"Save this private link")
        ui.send(b"\x1b[200~y\x1b[201~")
        ui.send(b"\x1b[C\r")
        ui.wait(b"[,] settings")
        roundtrip(port)
        ui.click(7, 31)  # Actions is anchored above the status line.
        ui.wait(b"Type to filter")
        ui.send(b"sett")
        ui.wait(b"Actions   1/1")
        ui.click(7, 30)  # The single matching settings action.
        ui.wait(b"Edit connection")
        ui.send(b"\x1b")
        ui.wait(b"[,] settings")
        roundtrip(port)
        ui.send(b"h")
        ui.wait(b"[t] Enable")
        ui.send(b"t")
        ui.wait(b"Save private diagnostic history")
        ui.send(b"y")
        ui.wait(b"[t] Disable")
        ui.send(b"h")
        ui.wait(b"[,] settings")
    history = config / "diagnostic-history.json"
    saved = history.read_text()
    assert secret not in saved and "127.0.0.1" not in saved
    assert history.stat().st_mode & 0o777 == 0o600
    assert any(e["event"] == "stopped" for e in json.loads(saved)["events"])
    assert (config / "client.link").read_text().strip() == link
    assert (config / "client.link").stat().st_mode & 0o777 == 0o600
    assert secret not in (config / "settings.json").read_text()
    settings = json.loads((config / "settings.json").read_text())
    assert settings["port"] == port
    assert settings["pool"] == 16 and settings["stream_idle"] == "1h"
    # test_unified.sh isolates the user service manager with a shim.
    assert shutil.which("systemctl") == str(root / "shim" / "systemctl")
    unit = config.parent / "systemd" / "user" / "rdp-broker-client.service"
    assert not unit.exists()
    subprocess.run([binary, "client", "-autostart=on"], check=True, timeout=10,
                   stdout=subprocess.DEVNULL)
    assert '"-pool" "16"' in unit.read_text()
    assert '"-stream-idle" "1h"' in unit.read_text()
    with Dashboard() as ui:
        ui.wait(b"[,] settings")
        roundtrip(port)
        ui.send(b"h")
        ui.wait(b"stopped")
        ui.send(b"D")
        ui.wait(b"Delete all saved events")
        ui.send(b"y")
        ui.wait(b"No saved events")
        ui.send(b"h")
        ui.wait(b"[,] settings")
        ui.send(b",")
        ui.wait(b"Edit connection")
        ui.send(b"1")
        ui.wait(b"Use saved link")
        ui.send(b"\t" + str(next_port).encode() + b"\r")
        ui.wait(b"Save this private link")
        ui.send(b"y")
        ui.wait(("socks=" + address(next_port)).encode())
        ui.wait(b"[,] settings")
        roundtrip(next_port)
    settings = json.loads((config / "settings.json").read_text())
    assert address(next_port) in unit.read_text()
    assert '"-pool" "16"' in unit.read_text()
    assert '"-stream-idle" "1h"' in unit.read_text()
    assert settings["port"] == next_port
    assert settings["pool"] == 16 and settings["stream_idle"] == "1h"


def create_and_reopen():
    os.environ["XDG_CONFIG_HOME"] = str(root / "publisher")
    public_port = free_port()
    with Dashboard() as ui:
        ui.wait(b"Import a connection link")
        # Go back past uninstall and update to the foreground server.
        ui.send(b"\x1b[A" * 3)
        ui.send(b"\r")
        ui.wait(b"Public host")
        ui.send(b"127.0.0.1\t" + str(public_port).encode() + b"\r")
        ui.wait(b"Save the server settings")
        ui.send(b"y")
        ui.wait(b"[,] settings")
        ui.send(b"\x1b[D")
        ui.wait(b"Type to filter")
        ui.send(b"copy")
        ui.wait(b"Actions   1/1")
        ui.send(b"\x1b[C")
        ui.wait(b"\x1b]52;c;")
        encoded = ui.seen.split(b"\x07", 1)[0]
        copied = base64.b64decode(encoded, validate=True).decode()
        assert copied.startswith("rdpbroker://")
        assert "@" + address(public_port) + "?pin=" in copied
    # Server output is synchronized with clipboard writes. The wrapper must
    # still report the true terminal size instead of the model's 100x32 default.
    with Dashboard(rows=24, cols=80) as ui:
        ui.wait(b"\x1b[?1006h")
        ui.wait(b"BBR   System default")
        ui.wait(b"[,] settings")
        ui.click(6, 23)
        ui.wait(b"Type to filter")
        ui.send(b"bbr")
        ui.wait(b"Actions   1/1")
        ui.send(b"\r")
        ui.wait(b"Settings")
        ui.send(b"\r")
        ui.wait(b"TCP control (BBR)")
        ui.send(b"\t\t\x1b[C\r")
        ui.wait(b"BBR when available")
        # Enter on the review screen cancels. Return to the same server.
        ui.send(b"\r")
        ui.wait(b"Settings")
        ui.send(b"\x1b")
        ui.wait(b"[,] settings")
        subprocess.run([binary, "-doctor"], check=True, timeout=15,
                       env=dict(os.environ, RDP_BROKER_LINK=copied),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


os.chdir(root)
psk = root / "external.psk"
psk.write_text(secret)
psk.chmod(0o600)
server_port = free_port()
server = [binary, "server", "-listen", address(server_port), "-psk-file", str(psk)]
link = subprocess.check_output(server + ["-print-link", "127.0.0.1"], text=True).strip()
assert secret in link
state = root / "test-state.json"
with subprocess.Popen(server + ["-tui=off", "-fallback=", "-allow-private",
                                "-admin", "127.0.0.1:0", "-state-file", str(state)],
                      stderr=subprocess.DEVNULL) as proc:
    try:
        wait_for(state)
        port = free_port()
        next_port = free_port()
        if sys.platform == "darwin":
            exercise_mac()
        else:
            exercise()
            create_and_reopen()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
