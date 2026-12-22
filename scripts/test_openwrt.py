#!/usr/bin/env python3
"""Offline integration test for the x86_64 router package.

Requires a clean disposable ext4 OpenWrt VM image with PassWall already
installed, a matching kernel, and one or three companion package builds.
All test traffic runs over private Unix sockets. No SSH, host routes,
forwarded ports or physical network interfaces are used.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess as sp
import tempfile
import time


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", choices=("24.10", "25.12"), required=True)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument(
        "--image",
        type=Path,
        required=True,
        help="clean image with PassWall and Xray or sing-box",
    )
    p.add_argument(
        "--peer-image",
        type=Path,
        help="optional smaller guest image for the two devices and the server",
    )
    p.add_argument(
        "--packages",
        type=Path,
        required=True,
        help="directory containing both packages and the local APK public key, if applicable",
    )
    p.add_argument(
        "--prior",
        type=Path,
        nargs=2,
        help="two earlier builds for active and stopped upgrades",
    )
    p.add_argument(
        "--server", type=Path, required=True, help="candidate x86_64 Linux rdp-broker"
    )
    p.add_argument(
        "--legacy", type=Path, help="an optional v0.6.4 x86_64 Linux rdp-broker"
    )
    p.add_argument("--bios", type=Path, help="optional QEMU BIOS location")
    p.add_argument("--firmware-dir", type=Path, help="optional QEMU firmware directory")
    return p.parse_args()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class VM:
    def __init__(self, work, args, name, net, media, root, memory=448, machine=1):
        self.tag = name
        self.work = work
        self.home = work / name
        self.home.mkdir(parents=True, exist_ok=True)
        self.disk = self.home / "boot.img"
        shutil.copyfile(root, self.disk)
        self.tty = self.home / "console"
        self.log = (self.home / "qemu.log").open("wb")
        command = [
            "qemu-system-x86_64",
            "-nodefaults",
            "-nographic",
            "-monitor",
            "none",
            "-accel",
            "tcg",
            "-cpu",
            "max",
            "-m",
            str(memory),
            "-smp",
            "2",
            "-chardev",
            f"socket,id=tty,path={self.tty},server=on,wait=off",
            "-serial",
            "chardev:tty",
            "-kernel",
            args.kernel.resolve(),
            "-append",
            "root=/dev/vda2 rootwait console=ttyS0,115200n8 panic=8 noinitrd loglevel=4",
            "-drive",
            f"file={self.disk},format=raw,if=virtio",
        ]
        if args.firmware_dir:
            command += ["-L", args.firmware_dir.resolve()]
        if args.bios:
            command += ["-bios", args.bios.resolve()]
        command += ["-drive", f"file={media},format=raw,if=virtio,readonly=on"]
        for i, line in enumerate(net):
            command += [
                "-netdev",
                line + f",id=n{i}",
                "-device",
                f"virtio-net-pci,netdev=n{i},romfile=,mac=52:54:00:12:{machine:02x}:{i + 1:02x}",
            ]
        require(
            net and all(n.startswith("stream,server=") for n in net),
            "private test connections only",
        )
        self.proc = sp.Popen(
            command, cwd=work, stdin=sp.DEVNULL, stdout=self.log, stderr=sp.STDOUT
        )
        self.console = socket.socket(socket.AF_UNIX)
        for i in range(100):
            if self.proc.poll() is not None:
                self.stop()
                raise RuntimeError(
                    "guest startup failed: "
                    + (self.home / "qemu.log").read_text()[-280:]
                )
            try:
                self.console.connect(str(self.tty))
                break
            except (ConnectionRefusedError, FileNotFoundError):
                time.sleep(0.05)
        else:
            self.stop()
            raise TimeoutError("no serial console")

    def read(self, delay=0.4):
        self.console.settimeout(delay)
        try:
            b = self.console.recv(32768)
            if not b:
                raise RuntimeError("guest serial closed")
            return b.decode(errors="replace").replace("\r", "")
        except TimeoutError:
            return ""

    def ready(self, wait=100):
        deadline = time.monotonic() + wait
        nextpulse = time.monotonic() + 3
        s = ""
        while time.monotonic() < deadline:
            s = (s + self.read())[-2200:]
            if "root@" in s and "#" in s:
                self.console.sendall(b"stty -echo; export PS1=''; echo BOOT-READY\r")

                for _ in range(3):
                    self.read(0.22)
                self.cmd(
                    "for a in 1 2 3 4 5 6 7 8 9; do ubus call system board >/dev/null 2>&1 && break; sleep 1; done; test -e /var/run/ubus/ubus.sock"
                )
                return
            if time.monotonic() >= nextpulse:
                self.console.sendall(b"\r")
                nextpulse = time.monotonic() + 1.5
        raise TimeoutError("guest failed to boot " + self.tag + " " + s[-299:])

    def cmd(self, cmd, timeout=45, fail=True, sensitive=False):
        mark = "E" + secrets.token_hex(4)
        start = "S" + mark
        out = ""
        require(len(cmd.encode()) <= 430, "serial fixture command too long")
        self.console.sendall(
            (
                "printf '\\n%s\\n' "
                + start
                + "; ( "
                + cmd
                + " ); printf '\\n%s:%s\\n' "
                + mark
                + " $?\r"
            ).encode()
        )
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            out += self.read()
            m = re.search(r"\n" + mark + r":(\d+)\n", out)
            if not m:
                continue
            msg = out[: m.start()].split("\n" + start + "\n")[-1].strip()
            if fail and int(m[1]):
                raise RuntimeError(
                    f"{self.tag} command failed {m[1]} "
                    + ("(private)" if sensitive else msg[-750:])
                )
            return msg
        raise TimeoutError(
            "guest command timeout " + ("(private)" if sensitive else out[-300:])
        )

    def attach(self):
        self.ready()
        self.cmd(
            "mount -t ext4 -o ro /dev/vdb /mnt;for i in $(seq 1 38);do ip -4 addr show dev lo|grep -q 'inet 127' && break; sleep 1;done;test -f /etc/config/network",
            timeout=75,
        )

    def reboot(self):
        before = self.cmd("cat /proc/sys/kernel/random/boot_id")
        self.console.sendall(b"sync;reboot\r")
        time.sleep(16)
        self.attach()
        require(
            before != self.cmd("cat /proc/sys/kernel/random/boot_id"),
            "guest did not reboot",
        )

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.console.close()
        self.log.close()

    def __enter__(self):
        return self

    def __exit__(self, typ, value, tb):
        self.stop()


def make_media(work, name, src, size=96):
    img = work / f"{name}.ext4"
    img.parent.mkdir(exist_ok=True)
    with img.open("wb") as f:
        f.truncate(size * 1024 * 1024)
    sp.run(["mkfs.ext4", "-q", "-F", "-d", src, img], check=True)
    return img


def setup(d, who):
    s = """config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1'
 option netmask '255.0.0.0'

"""
    if who == "router":
        s += """config device
 option type 'bridge'
 option name 'br-lan'
 list ports 'eth0'
 list ports 'eth2'

config interface 'lan'
 option proto 'static'
 option device 'br-lan'
 option ipaddr '192.168.40.1'
 option netmask '255.255.255.0'

config interface 'wan'
 option proto 'static'
 option device 'eth1'
 option ipaddr '10.88.1.2'
 option netmask '255.255.255.0'
 option gateway '10.88.1.1'
"""
    else:
        addr = {"a": "192.168.40.11", "b": "192.168.40.12", "peer": "10.88.1.1"}[who]
        s += f"""config interface 'lan'
 option device 'eth0'
 option proto 'static'
 option ipaddr '{addr}'
 option netmask '255.255.255.0'
"""
        if who != "peer":
            s += " option gateway '192.168.40.1'\n"
    (d / ("net-" + who)).write_text(s)


def copy_packages(folder, target, version):
    target.mkdir()
    for name in ["rdp-broker-core", "luci-app-rdp-broker"]:
        pattern = name + ("_*.ipk" if version == "24.10" else "-*.apk")
        matches = list(folder.glob(pattern))
        require(len(matches) == 1, "supply exactly one package per component")
        shutil.copyfile(matches[0], target / matches[0].name)
    for name in ["install.sh", "SHA256SUMS"]:
        shutil.copyfile(folder / name, target / name)
    if version == "25.12":
        for name in ["rdp-broker-dev.pem", "packages.adb"]:
            shutil.copyfile(folder / name, target / name)


def install(vm, index):
    vm.cmd(
        f"sh /mnt/set{index}/install.sh >/tmp/lab-install 2>&1 || {{ tail -9 /tmp/lab-install; exit 1; }}",
        timeout=180,
    )
    print(f"PASS package installation {index}", flush=True)


def status(vm):
    result = vm.cmd("rdp-broker-core call status </dev/null; echo", sensitive=True)
    for line in result.splitlines():
        if line.startswith("{"):
            obj = json.loads(line)
            require(
                "link" not in obj and "rdpbroker://" not in line,
                "status exposed private data",
            )
            return obj
    raise RuntimeError("missing status response")


def wait_client(vm, state, udp=None):
    deadline = time.monotonic() + 70
    while time.monotonic() < deadline:
        snap = status(vm)
        if snap.get("state") == state and (udp is None or snap.get("udp") == udp):
            return snap
        time.sleep(0.4)
    raise RuntimeError(f"router failed to enter {state}")


def act(vm, action, revision):
    require(re.fullmatch("[A-Z2-7]+", revision), "invalid profile revision")
    status = vm.cmd(
        'echo \'{"revision":"'
        + revision
        + '","confirm":true}\' | rdp-broker-core call '
        + action
        + ";echo",
        sensitive=True,
    )
    require('"ok":true' in status, action + " failed")


def wait_listener(vm, port):
    # TCG can spend several seconds loading a new guest binary. Waiting
    # on the actual listening socket also catches an early process exit.
    vm.cmd(
        'for i in $(seq 1 20); do kill -0 "$(cat /tmp/fixture-pid)" 2>/dev/null || exit 1; '
        f"netstat -lnt | grep -q ':{port} ' && exit 0; sleep 1; done; exit 1",
        timeout=38,
    )


def launch_server(vm, executable):
    vm.cmd(
        "umask 077; mkdir -p /tmp/origin; cd /tmp/origin;cp /mnt/origin/* .;chmod 600 key *.pem;chmod 755 "
        + executable
        + "; ./"
        + executable
        + " server -listen 10.88.1.1:23001 -psk-file key -tui=off -no-update-check -replay-file= -fallback= -allow-private >/tmp/server-log 2>&1 </dev/null & echo $! >/tmp/fixture-pid",
        sensitive=True,
    )
    wait_listener(vm, 23001)


def prepare(work, args):
    # Every file on the read-only guest media belongs to this process.
    client = work / "client"
    origin = work / "peer" / "origin"
    device = work / "device"
    for d in [client, origin, device]:
        d.mkdir(parents=True)
    for i, path in enumerate([*(args.prior or []), args.packages]):
        copy_packages(path, client / f"set{i}", args.version)
    for src, name in [(args.server, "server"), (args.legacy, "legacy")]:
        if src:
            shutil.copyfile(src, origin / name)
            (origin / name).chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("RDP_BROKER_")}
    env.update(HOME=str(work), XDG_CONFIG_HOME=str(work), XDG_CACHE_HOME=str(work))
    env["RDP_BROKER_PSK"] = secrets.token_hex(24)
    (origin / "key").write_text(env["RDP_BROKER_PSK"])
    owner = origin / ("legacy" if args.legacy else "server")
    link = sp.check_output(
        [owner, "server", "-print-link", "10.88.1.1:23001"],
        cwd=origin,
        env=env,
        text=True,
        timeout=20,
    ).strip()
    require(link.startswith("rdpbroker://"), "link creation failed")
    cfg = dict(link=link, port=13987, boot=True, confirm=True, node=True)
    (client / "request").write_text(json.dumps(cfg))
    (client / "manual").write_text(json.dumps(dict(cfg, link="", boot=False)))
    (client / "offline").write_text(
        json.dumps(dict(cfg, link=link.replace("10.88.1.1:23001", "10.88.1.1:23002")))
    )
    (client / "conflict").write_text(json.dumps(dict(cfg, link="", port=13986)))
    setup(client, "router")
    setup(origin.parent, "peer")
    setup(device, "a")
    setup(device, "b")
    probe = Path(__file__).with_name("test_openwrt_peer.go").resolve()
    sp.run(
        [
            "go",
            "build",
            "-trimpath",
            "-ldflags=-s -w",
            "-o",
            str(device / "check"),
            str(probe),
        ],
        check=True,
        env={**os.environ, "GOARCH": "amd64", "GOOS": "linux", "CGO_ENABLED": "0"},
    )
    shutil.copyfile(device / "check", origin.parent / "check")
    shutil.copyfile(device / "check", client / "check")
    for dest in [device, origin.parent, client]:
        (dest / "check").chmod(0o755)
    return (
        make_media(work, "router", client, 144),
        make_media(work, "peer", origin.parent),
        make_media(work, "devices", device, 24),
    )


def check_path(vm, label, expected):
    output = vm.cmd("/mnt/check check", timeout=35)
    require(
        all(p + " observed=" + expected in output for p in ["tcp4", "udp4"]),
        label + " observed wrong route",
    )
    print("PASS", label, "TCP and UDP observed by peer as", expected, flush=True)


def select_device(vm):
    # The isolated test acts as the operator in PassWall. The installed
    # software never edits the default or device rules.
    vm.cmd(
        'NODE=$(uci -X show passwall|sed -n \'s/^passwall\\.\\(rdpb[a-z2-7]*\\)=nodes$/\\1/p\'|head -1); test -n "$NODE" && uci set passwall.lab=acl_rule && uci set passwall.lab.node="$NODE"'
    )
    settings = [
        "enabled=1",
        "mode=1",
        "sources=192.168.40.11",
        "use_global_config=0",
        "remarks=DeviceA",
        "proxy_mode_preset=global",
        "chn_list=0",
        "use_gfw_list=0",
        "tcp_proxy_mode=proxy",
        "udp_proxy_mode=proxy",
        "tcp_redir_ports=8080",
        "udp_redir_ports=8080",
        "dns_shunt=dnsmasq",
        "dns_mode=dns2socks",
        "remote_dns=10.88.1.1",
    ]
    for setting in settings:
        vm.cmd("uci set passwall.lab." + setting)
    vm.cmd(
        "uci set passwall.@global[0].acl_enable=1 && uci set passwall.@global_delay[0].start_delay=0 && uci commit passwall"
    )
    vm.cmd(
        "/etc/init.d/passwall start >/tmp/start-test.log 2>&1 && sleep 3", timeout=180
    )


def replace(vm, snap, fixture):
    revision = snap["revision"]
    require(re.fullmatch("[A-Z2-7]+", revision), "unexpected revision")
    data = vm.cmd(
        'sed \'s/}$/,"revision":"'
        + revision
        + "\"}/' /mnt/"
        + fixture
        + " | rdp-broker-core call apply; echo",
        sensitive=True,
        timeout=40,
    )
    return json.loads(data[data.index("{") :].splitlines()[0])


def lifecycle(router, peer, args):
    router.cmd(
        "test ! -e /etc/rdp-broker/connection.json && test ! -f /usr/bin/rdp-broker-core && test -f /etc/config/passwall && test ! -f /etc/config/passwall-orig"
    )
    before = router.cmd("uci get passwall.@global[0].enabled")
    require(before == "0", "a clean PassWall configuration is required")
    install(router, 0)
    require(not status(router)["configured"], "found personal data in the guest")
    router.cmd(
        "rdp-broker-core call apply </mnt/request >/tmp/apply",
        timeout=32,
        sensitive=True,
    )
    snap = wait_client(
        router, "connected", "server_upgrade_required" if args.legacy else "available"
    )
    require(snap["passwall"]["managed"], "missing managed node")
    print("PASS local node with", snap["passwall"]["engine"], flush=True)
    if args.legacy:
        peer.cmd(
            'pid="$(cat /tmp/fixture-pid)"; kill -TERM "$pid" || exit 1; '
            'for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || exit 0; sleep 1; done; exit 1'
        )
        launch_server(peer, "server")
        snap = wait_client(router, "connected", "available")
        print("PASS v0.6.4 capability and connection recovery", flush=True)
    saved = replace(router, snap, "request")
    require(
        saved["ok"] and saved["pid"] == snap["pid"],
        "repeat save interrupted the connection",
    )
    require(
        router.cmd("uci -X show passwall |grep -c '^passwall.rdpb[a-z2-7]*=nodes$'")
        == "1",
        "duplicate node",
    )
    require(
        router.cmd("uci get passwall.@global[0].enabled") == before,
        "default was changed",
    )
    router.cmd(
        "/mnt/check hold </dev/null >/dev/null 2>&1 & echo $! >/tmp/fixture-pid"
    )
    wait_listener(router, 13986)
    result = replace(router, saved, "conflict")
    require(
        result.get("error") == "port_in_use" and status(router)["pid"] == saved["pid"],
        "occupied port changed the running client",
    )
    result = replace(router, saved, "offline")
    require(
        not result["ok"] and result["error"] == "start",
        "bad connection was accepted or rollback failed",
    )
    snap = wait_client(router, "connected", "available")
    require(saved["revision"] == snap["revision"], "old settings were not restored")
    print("PASS idempotence, port conflict and failed replacement rollback", flush=True)
    if args.prior:
        manual = replace(router, snap, "manual")
        require(manual["ok"] and not manual["boot"] and manual["pid"] == snap["pid"],
                "could not disable automatic startup without a restart")
        router.cmd("! /etc/init.d/rdp-broker enabled")
        install(router, 1)
        active = wait_client(router, "connected", "available")
        require(
            active["pid"] != snap["pid"] and active["revision"] == manual["revision"] and not active["boot"],
            "live upgrade failed",
        )
        router.cmd("! /etc/init.d/rdp-broker enabled && test ! -e /tmp/rdp-broker-maintenance/resume")
        print("PASS running client resumed with autostart disabled", flush=True)
        saved = replace(router, active, "request")
        require(saved["ok"] and saved["boot"], "could not restore boot preference")
        act(router, "stop", saved["revision"])
        wait_client(router, "stopped")
        install(router, 2)
        paused = wait_client(router, "stopped")
        require(
            paused["revision"] == saved["revision"] and paused["boot"],
            "inactive upgrade changed state",
        )
        router.reboot()
        recovered = wait_client(router, "connected", "available")
        require(recovered["revision"] == saved["revision"], "profile changed on reboot")
        print("PASS live upgrade, stopped upgrade and reboot", flush=True)


def scenario(work, args):
    router_media, peer_media, device_media = prepare(work, args)
    peer_img = args.peer_image or args.image
    sockets = [work / name for name in ("a.sock", "peer.sock", "b.sock")]

    def nic(index, server=False):
        return (
            "stream,server="
            + ("on" if server else "off")
            + ",addr.type=unix,addr.path="
            + str(sockets[index])
        )

    with contextlib.ExitStack() as stack:
        router = stack.enter_context(
            VM(
                work,
                args,
                "router-live",
                [nic(i, True) for i in range(3)],
                router_media,
                args.image,
                memory=680,
                machine=11,
            )
        )
        for _ in range(120):
            if all(s.exists() for s in sockets):
                break
            time.sleep(0.1)
        a = stack.enter_context(
            VM(
                work,
                args,
                "device-a",
                [nic(0)],
                device_media,
                peer_img,
                memory=256,
                machine=12,
            )
        )
        b = stack.enter_context(
            VM(
                work,
                args,
                "device-b",
                [nic(2)],
                device_media,
                peer_img,
                memory=256,
                machine=13,
            )
        )
        peer = stack.enter_context(
            VM(
                work,
                args,
                "remote",
                [nic(1)],
                peer_media,
                peer_img,
                memory=512,
                machine=14,
            )
        )
        for vm, tag in [(router, "router"), (peer, "peer"), (a, "a"), (b, "b")]:
            vm.attach()
            firmware = vm.cmd("cat /etc/openwrt_release |grep DISTRIB_RELEASE")
            require(args.version + "." in firmware, "wrong version")
            vm.cmd(
                "cp /mnt/net-"
                + tag
                + " /etc/config/network && /etc/init.d/network restart; sleep 3",
                timeout=65,
            )
        peer.cmd(
            "ip addr add 198.19.0.80/32 dev lo; /mnt/check echo >/tmp/echo-log 2>&1 </dev/null & echo $! >/tmp/fixture-pid"
        )
        wait_listener(peer, 8080)
        launch_server(peer, "legacy" if args.legacy else "server")
        check_path(a, "A baseline", "10.88.1.2")
        check_path(b, "B baseline", "10.88.1.2")
        lifecycle(router, peer, args)
        check_path(a, "A after installation", "10.88.1.2")
        select_device(router)
        check_path(a, "A selected", "198.19.0.80")
        check_path(b, "B unselected", "10.88.1.2")
        snap = status(router)
        require(
            snap["passwall"]["in_use"]
            and snap.get("rx", 0) > 0
            and snap.get("tx", 0) > 0,
            "missing usage",
        )
        act(router, "stop", snap["revision"])
        wait_client(router, "stopped")
        blocked = a.cmd("/mnt/check check", timeout=35, fail=False)
        require(
            all(kind + " unavailable" in blocked for kind in ("tcp4", "udp4"))
            and "observed=" not in blocked,
            "unexpected delivery while the managed client was down",
        )
        print("PASS A had no direct TCP or UDP delivery during client stop", flush=True)
        check_path(b, "B during client stop", "10.88.1.2")
        act(router, "start", snap["revision"])
        snap = wait_client(router, "connected", "available")
        check_path(a, "A after recovery", "198.19.0.80")
        result = router.cmd("rdp-broker-core uninstall --yes;echo exit=$?", fail=False)
        require(
            "exit=1" in result
            and "PassWall" in result
            and status(router)["pid"] == snap["pid"],
            "removal of a referenced node was allowed",
        )
        router.cmd(
            "/etc/init.d/passwall stop >/tmp/lab-stop 2>&1;uci delete passwall.lab && uci commit passwall",
            timeout=120,
        )
        # A removed network manager may leave its UCI configuration behind.
        # Keep that file in place to exercise the real owned-node cleanup.
        router.cmd("mv /etc/init.d/passwall /tmp/passwall-init")
        router.cmd("rdp-broker-core uninstall --yes >/tmp/removal 2>&1", timeout=135)
        router.cmd("mv /tmp/passwall-init /etc/init.d/passwall")
        router.cmd(
            "test ! -e /usr/bin/rdp-broker-core && test ! -e /usr/libexec/rpcd/rdp-broker && test ! -e /etc/rdp-broker/connection.json && test -f /etc/config/passwall && ! uci show passwall|grep -q '^passwall.rdpb'"
        )
        print(
            "PASS checked removal and unrelated settings on", args.version, flush=True
        )


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run the disposable test as an ordinary user.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="broker-ow-", dir="/tmp") as tmp:
        scenario(Path(tmp), parse_args())
