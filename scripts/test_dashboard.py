"""PTY smoke tests for the first-run and attached dashboards."""

import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import pty
import plistlib
import secrets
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

    def wait(self, marker, timeout=10):
        until = time.monotonic() + timeout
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

    def wait_for_reattach(self, endpoint):
        # Quitting the chooser can repaint the old ATTACH header. Only
        # inspect the next dashboard, after the supervisor has restarted.
        self.wait(b"\x1b[?1006l")
        self.wait(b"\x1b[?1006h", timeout=30)
        try:
            self.wait(b"ATTACH")
        except AssertionError:
            # Keep raw terminal contents, including links, out of CI logs.
            for message in (b"separately managed client", b"could not restart",
                            b"did not start", b"cannot verify", b"FOREGROUND",
                            b"could not open", b"failed to connect"):
                if message in self.seen:
                    raise AssertionError(f"reattach failed: {message!r}") from None
            raise
        self.wait(("server=" + endpoint).encode())
        self.wait(b"[c] servers")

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


@contextmanager
def connected_pair(port):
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
                yield local, peer


def exchange(local, peer):
    peer.sendall(b"roundtrip")
    assert recv(local, 9) == b"roundtrip"
    local.sendall(b"response")
    assert recv(peer, 8) == b"response"


def roundtrip(port):
    with connected_pair(port) as pair:
        exchange(*pair)


@contextmanager
def second_server():
    other = root / "second"
    other.mkdir(mode=0o700)
    key = other / "server.psk"
    key.write_text(secret + "-second")
    key.chmod(0o600)
    endpoint = address(free_port())
    command = [binary, "server", "-listen", endpoint, "-psk-file", str(key)]
    other_link = subprocess.check_output(command + ["-print-link", "127.0.0.1"], cwd=other, text=True).strip()
    state_file = other / "test-state.json"
    args = ["-tui=off", "-fallback=", "-allow-private", "-admin", "127.0.0.1:0", "-state-file", str(state_file)]
    with subprocess.Popen(command + args, cwd=other, stderr=subprocess.DEVNULL) as backup:
        try:
            wait_for(state_file)
            yield backup, endpoint, other_link
        finally:
            if backup.poll() is None:
                backup.terminate()
                backup.wait(timeout=10)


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
        registration = plist.read_bytes()
        with second_server() as (_, endpoint, other_link):
            with Dashboard() as ui:
                ui.wait(b"[c] servers")
                ui.send(b"c")
                ui.wait(b"[a] add")
                ui.send(b"a")
                ui.wait(b"Private link")
                ui.send(b"\x1b[200~" + other_link.encode() + b"\x1b[201~")
                ui.wait(b"hidden")
                ui.send(b"\r")
                ui.wait(b"Save server")
                ui.send(b"y")
                ui.wait(endpoint.encode())
                ui.wait(b"[d] delete")
                assert json.loads(runtime.read_bytes())["pid"] == pid
                ui.send(b"\r")
                ui.wait(b"Switch to")
                ui.send(b"y")
                ui.wait_for_reattach(endpoint)
                roundtrip(port)
            assert plist.read_bytes() == registration
            assert json.loads(runtime.read_bytes())["pid"] != pid
            assert (config / "client.link").read_text().strip() == other_link
            assert (config / "servers.json").stat().st_mode & 0o777 == 0o600
            roundtrip(port)
            print("PASS Mac terminal switch via launchd without re-registration")
        subprocess.run([binary, "uninstall", "--yes"], check=True, timeout=30)
        assert not runtime.exists() and not plist.exists() and not Path(binary).exists()
        assert not (config / "client.link").exists()
        assert not (config / "servers.json").exists()
        assert ctl("print", job) in (3, 113)
        print("PASS Mac login opt-in, real launchd, attach, detach, data transfer and removal")
    finally:
        if plist.exists() and plistlib.loads(plist.read_bytes())["ProgramArguments"][0] == binary:
            ctl("bootout", job)


def exercise_server_usage(previous=None):
    # These clients use the same link and address, but distinct processes.
    # The test server is still fresh and has seen no other application data.
    children = []
    try:
        executables = [binary, binary]
        if previous:
            executables.append(previous)
        for i, client in enumerate(executables):
            endpoint = free_port()
            runtime = root / f"meter-client-{i}.json"
            child = subprocess.Popen(
                [client, "client", "-daemon", "-socks", address(endpoint),
                 "-pool", "1", "-state-file", str(runtime)],
                env=dict(os.environ, RDP_BROKER_LINK=link),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            children.append(child)
            wait_for(runtime)
            roundtrip(endpoint)
        upload, download = 8 * len(children), 9 * len(children)
        with Dashboard("server", "-attach", "-state-file", str(state), "-no-update-check") as ui:
            ui.wait(b"Known clients 2" if previous else b"Clients 2")
            ui.wait(f"Sessions {len(children)}/64".encode())
            if previous:
                ui.wait(b"1 unclassified")
            ui.wait(b"Steady")
            ui.wait(b"[t] clients")
            ui.send(b"t")
            ui.wait(b"Clients & traffic")
            ui.wait(f"Upload {upload} B".encode())
            ui.wait(f"Download {download} B".encode())
            ui.wait(b"[r] monthly reset")
            ui.send(b"r")
            ui.wait(b"Monthly reset")
            ui.send(b"31\r")
            ui.wait(b"Keep current usage")
            ui.send(b"y")
            ui.wait(b"Schedule saved")
            ui.send(b"\x1b")
            ui.wait(b"[t] clients")
        record = json.loads((root / "rdp-broker-replay.log.traffic.json").read_bytes())
        assert record["reset_day"] == 31 and record["upload_bytes"] == upload and record["download_bytes"] == download
        print("PASS server usage panel, two reported clients, exact byte counts and confirmed schedule")
        if previous:
            print("PASS previous release contributes bytes and one unclassified session")
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=10)


def exercise_panel_keys(ui):
    ui.send(b"i")
    ui.wait(b"Details")
    ui.wait(b"[Esc] back")
    ui.send(b" \rx")
    ui.wait(b"PRIVACY ON")
    ui.wait(b"pin=sha256:<redacted>")
    ui.send(b"x")
    ui.wait(b"Privacy redaction OFF")
    ui.send(b"i")
    ui.wait(b"[i] details")

    ui.send(b"p")
    ui.wait(b"[PAUSED]")
    ui.send(b"?")
    ui.wait(b"Keybindings")
    ui.wait(b"[Esc] back")
    ui.send(b"\x1b[A?")
    ui.wait(b"[i] details")
    ui.send(b"p")
    ui.wait(b"Log scroll resumed")

    ui.send(b"/")
    ui.wait(b"filter: /")
    ui.send(b"\x1b[200~" + b"a" * ui.cols + b"END\x1b[201~")
    ui.wait(b"END_")
    ui.send(b"\x1b[D")
    ui.wait(b"EN_D")
    ui.send(b"\x1b")
    ui.wait(b"[i] details")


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
        exercise_panel_keys(ui)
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


def exercise_saved_servers():
    # Exercise independent peers. Only stopping the selected server should
    # close the established connection to a controlled loopback origin.
    saved_settings = (config / "settings.json").read_bytes()
    unit = config.parent / "systemd/user/rdp-broker-client.service"
    registration = unit.read_bytes()

    with second_server() as (backup, second_addr, other_link):
        with Dashboard() as ui:
            ui.wait(b"[c] servers")
            roundtrip(next_port)
            with connected_pair(next_port) as pair:
                ui.send(b"c")
                ui.wait(b"[a] add")
                ui.send(b"a")
                ui.wait(b"Private link")
                ui.send(b"\x1b[200~" + other_link.encode() + b"\x1b[201~")
                ui.wait(b"hidden")
                ui.send(b"\tOffice\r")
                ui.wait(b"Save server")
                ui.send(b"y")
                ui.wait(b"Office")
                ui.wait(b"[d] delete")
                assert (config / "client.link").read_text().strip() == link
                assert (config / "servers.json").stat().st_mode & 0o777 == 0o600
                exchange(*pair)
                ui.send(b"\r")
                ui.wait(b"Switch to")
                ui.send(b"\r")
                ui.wait(b"[d] delete")
                exchange(*pair)
            ui.send(b"\x1b")
            ui.wait(b"[c] servers")
            ui.send(b"x")
            ui.wait(b"PRIVACY ON")
            ui.send(b"c")
            ui.wait(b"[d] delete")
            ui.send(b"\x1b[B\r")
            ui.wait(b"Switch to")
            ui.send(b"y")
            ui.wait(b"\x1b[?1006l")
            ui.wait(b"\x1b[?1006h")
            ui.wait(b"PRIVACY ON")
            ui.wait(b"[c] servers")
            ui.send(b"x")
            ui.wait(("server=" + second_addr).encode())
            roundtrip(next_port)
        assert (config / "client.link").read_text().strip() == other_link
        assert (config / "settings.json").read_bytes() == saved_settings
        assert unit.read_bytes() == registration
        with Dashboard() as ui:
            ui.wait(("server=" + second_addr).encode())
            ui.wait(b"Office")
            ui.wait(b"[c] servers")
            with connected_pair(next_port) as (local, peer):
                exchange(local, peer)
                backup.terminate()
                backup.wait(timeout=10)
                assert peer.recv(1) == b"", "the stream did not go through the second server"
    # The saved server is now unavailable. Switching back must still work.
    exercise_attached_switch(address(server_port))
    assert (config / "client.link").read_text().strip() == link
    assert (config / "settings.json").read_bytes() == saved_settings
    assert secret.encode() not in unit.read_bytes()
    print("PASS saved servers, cancellation, two live peers, reopen and switch back")


def exercise_attached_switch(expected_addr):
    # Act as the test supervisor. A registered daemon requests restart
    # with exit 75. No real systemd or desktop login tasks are used.
    shim = root / "shim/systemctl"
    assert shutil.which("systemctl") == str(shim)
    original = shim.read_bytes()
    pidfile = root / "active-client"
    unit = config.parent / "systemd/user/rdp-broker-client.service"
    before = unit.stat()
    runtime = config / "client-daemon.json"
    command = [binary, "-daemon", "-link-file", str(config / "client.link"),
               "-socks", address(next_port), "-pool", "16", "-stream-idle", "1h"]
    shim.write_text('#!/bin/sh\n[ "$1" = --user ] || exit 1\n'
                    'case "$2" in is-enabled) exit 0;; show) cat "$HOME/../active-client";; *) exit 1;; esac\n')
    # Explicit management credentials may stay the same across a real
    # supervisor restart. They must not serve as a process identifier.
    daemon_env = dict(os.environ, RDP_BROKER_ADMIN_TOKEN=secrets.token_hex(24))
    daemon = subprocess.Popen(command, env=daemon_env, stderr=subprocess.DEVNULL)
    try:
        pidfile.write_text("0")
        wait_for(runtime)
        previous_link = (config / "client.link").read_bytes()
        with Dashboard() as ui:
            ui.wait(b"ATTACH")
            ui.wait(b"[c] servers")
            ui.send(b"c")
            ui.wait(b"[d] delete")
            ui.send(b"\x1b[B\r")
            ui.wait(b"Switch to")
            ui.send(b"y")
            ui.wait(b"separately managed client")
        assert daemon.poll() is None, "unrelated supervisor PID was ignored"
        assert previous_link == (config / "client.link").read_bytes()
        pidfile.write_text(str(daemon.pid))
        # An unusable catalog must be detected before an edit can stop the
        # current daemon. Keep the existing settings and link intact.
        book = config / "servers.json"
        previous_book = book.read_bytes()
        book.write_bytes(b"partial")
        try:
            with Dashboard() as ui:
                ui.wait(b"[c] servers")
                ui.send(b",")
                ui.wait(b"Edit connection")
                ui.send(b"1")
                ui.wait(b"Use saved link")
                ui.send(b"\r")
                ui.wait(b"Save this private link")
                ui.send(b"y")
                ui.wait(b"cannot read the saved servers")
            assert daemon.poll() is None, "invalid catalog stopped the current client"
            assert (config / "client.link").read_bytes() == previous_link
        finally:
            book.write_bytes(previous_book)
        with Dashboard() as ui:
            ui.wait(b"ATTACH")
            ui.wait(b"[c] servers")
            ui.send(b"c")
            ui.wait(b"[d] delete")
            ui.send(b"\x1b[B\r")
            ui.wait(b"Switch to")
            ui.send(b"y")
            assert daemon.wait(timeout=8) == 75, "expected a supervised restart"
            daemon = subprocess.Popen(command, env=daemon_env, stderr=subprocess.DEVNULL)
            pidfile.write_text(str(daemon.pid))
            wait_for(runtime)
            ui.wait_for_reattach(expected_addr)
            roundtrip(next_port)
        assert daemon.poll() is None, "detaching stopped the selected server"
        assert os.path.samestat(before, unit.stat()), "switch replaced the service registration"
        roundtrip(next_port)
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=10)
        shim.write_bytes(original)
    print("PASS attached client switch without service registration changes")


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
        exercise_panel_keys(ui)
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
        if len(sys.argv) == 4:
            exercise_server_usage(previous=sys.argv[3])
        elif sys.platform == "darwin":
            exercise_mac()
        else:
            exercise_server_usage()
            exercise()
            exercise_saved_servers()
            create_and_reopen()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
