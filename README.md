# rdp-broker

An RDP-shaped (`mstsc` / port 3389) TCP+UDP **emulated endpoint** tunnel with a local SOCKS5 front end, fail-closed TLS **cert pinning**, Windows 11 25H2 SChannel `ClientHello` shaping, full-`ClientHello`-bound **knocks** with persistent replay protection, **decoy**-proxied `X.224` with shared-cert **decoy parity**, `MS-RDPEUDP`-shaped UDP framing with a 1-RTT **cover handshake** and size-adaptive tail padding, Reed-Solomon FEC, `minRTT`-relative KCP pacing, out-of-band encrypted UDP **health probes**, adaptive **transport mode** selection (`auto|udp|tcp`), optional UDP **hop buckets**, automatic UDP↔TCP failover, default-deny server egress ACL, structured `log/slog` observability, a pure-Go Bubble Tea client CLI TUI (`-tui`), a 6-stage **preflight check** (`-doctor`), redacted **diagnostic bundle** export (`-diag-out`), and opt-in loopback server admin/pprof endpoints (`-admin`, `-pprof`).

> **Wire format (v4):** `rdp-broker` uses the v4 wire format on both the TCP **control channel** and UDP **data plane** (carrying a 1-byte encrypted inner frame tag inside `uFlags = 0x0008` AEAD payloads: `0x00` for KCP/FEC data, `0x01` for out-of-band **health probes**, alongside `MTU = 1240`, `nc=0`, size-adaptive padding, and the 48-byte `GrantVersion = 3` **session grant**).

```
 SOCKS5 client ──► rdp-broker-client ──┬── Data plane (UDP): single-port 3389/udp default (or opt-in -udp-ports hop buckets)
                                       │     SYN→SYN+ACK→ACK cover handshake + 20B masked MS-RDPEUDP hdr
                                       │     + AEAD(0x00 KCP/FEC | 0x01 OOB health probe) + size-adaptive pad
                                       │
                                       └── Control channel (TCP): X.224 CR/CC + uTLS (Win11 25H2 + bound Random knock) + smux
                                                                        │
                                                                 rdp-broker-server ──┬── valid knock: shared-cert TLS (no NewSessionTicket) + 48B v3 grant + smux
                                                                                     └── probe/replay: pre-dialed decoy X.224 + immediate splice (xrdp)
```

## Layout

| Path | Purpose |
|---|---|
| `internal/cli/psk.go` | Pre-shared key loader `ResolvePSK` / `ResolvePSKFromFlagSet` (`-psk-file` > explicit `-psk` > `RDP_BROKER_PSK` > `DefaultDevPSK`) |
| `internal/obs/` | `log/slog` structured logging (`obs.go`), bounded 1,000-entry ring buffer, dynamic level switching, non-blocking TUI log subscriptions, and secret/privacy redaction (`redact.go`) |
| `internal/proto/` | Win11 25H2 `X.224 CR`/`CC` templates & structural parsers (`rdp.go`), SChannel `uTLS` profile (`tls_profile.go`), **control channel** handshake (`control.go`), **cert pin** (`pin.go`), 48-byte v3 **session grant** (`grant.go`), SOCKS5 framing (`socks5.go`), and wire `Fuzz*` targets (`fuzz_test.go`) |
| `internal/transport/` | 20-byte `MS-RDPEUDP`-shaped UDP framing (`udp_wire.go`), `clientUDPConn` (`udp_client.go`), `ServerUDPRouter` (`udp_router.go`), `4 MiB` socket buffers (`udp_sockbuf.go`), **hop buckets** (`hop.go`, `hop_pool.go`), **transport mode** (`mode.go`), KCP/`smux` sessions (`session.go`), `minRTT` pacing (`pacer.go`), `FailoverRouter` (`failover.go`), pooled relay (`relay.go`), and `Fuzz*` targets (`fuzz_test.go`) |
| `internal/server/` | Listener (`server.go`), `controlGate` pre-auth bounds/decoy `X.224` proxy & `selectedProtocol=0x0` diagnostic (`control_gate.go`), persistent `replayGuard` with typed failure attribution (`replay.go`), auto/shared TLS cert lifecycle (`cert.go`), default-deny private egress ACL (`egress.go`), `ServerStatusSnapshot` telemetry (`status.go`), read-only loopback `-admin` + `-pprof` HTTP server (`admin.go`), and replay `Fuzz*` targets (`fuzz_test.go`) |
| `internal/client/` | Fail-closed **cert pin** check, TCP **control channel** RTT measurement, live `SetTransportMode`/`SetMaxMbps`/`Reconnect` (`client.go`), `ClientStatusSnapshot` telemetry (`telemetry.go`), isolated 6-stage **preflight check** (`preflight.go`), redacted **diagnostic bundle** export (`diag.go`), and SOCKS5 listener |
| `internal/tui/` | Pure-Go Bubble Tea + Lip Gloss interactive CLI dashboard (`mode.go`, `model.go`, `view.go`, `sparkline.go`) with `-tui=auto|on|off` TTY auto-detection |
| `internal/e2e/` | Loopback end-to-end suite (SOCKS5, Win11 SChannel, **decoy parity**, UDP v4, FEC, pacing, **hop buckets**, ACL, **transport modes**, packet-impairment proxy `impairment_test.go`, goroutine-leak teardown `leak_test.go`, `preflight_test.go`, `server_admin_test.go`, `telemetry_test.go`) |
| `cmd/{server,client}` | CLI binaries (`rdp-broker-server`, `rdp-broker-client`) and flag/PSK/doctor/startup validation tests |

## Build

Requires Go `1.27.4+` (matching `go.mod`). Run from the repository root:

```bash
# Native build
go build -o bin/rdp-broker-server ./cmd/server
go build -o bin/rdp-broker-client ./cmd/client

# Cross-compile Linux amd64 VPS server + Windows amd64 client
GOOS=linux GOARCH=amd64 go build -o bin/rdp-broker-server-linux-amd64 ./cmd/server
GOOS=linux GOARCH=amd64 go build -o bin/rdp-broker-client-linux-amd64 ./cmd/client
GOOS=windows GOARCH=amd64 go build -o bin/rdp-broker-server.exe ./cmd/server
GOOS=windows GOARCH=amd64 go build -o bin/rdp-broker-client.exe ./cmd/client
```

PowerShell (`Windows`):

```powershell
$env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -o bin\rdp-broker-server.exe .\cmd\server
go build -o bin\rdp-broker-client.exe .\cmd\client
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -o bin\rdp-broker-server-linux-amd64 .\cmd\server
go build -o bin\rdp-broker-client-linux-amd64 .\cmd\client
Remove-Item Env:GOOS, Env:GOARCH
```

## CLI Flags & Defaults

### Pre-Shared Key Precedence (`rdp-broker-server` & `rdp-broker-client`)

Both CLIs resolve the PSK in strict precedence order:
1. `-psk-file <path>` (reads file, trims trailing whitespace/newlines; fails startup if unreadable or empty)
2. Explicit `-psk <value>` flag (avoid on shared hosts where `/proc` or `ps` is visible)
3. `RDP_BROKER_PSK` environment variable (recommended when not using `-psk-file`)
4. Built-in development default (`change-this-super-secret-key`, for local dev only)

### `rdp-broker-server`

| Flag | Default | Description |
|---|---|---|
| `-listen` | `:3389` | TCP **control channel** + base UDP **data plane** listen address |
| `-fallback` | `127.0.0.1:33890` | Real `xrdp`/RDP **decoy** endpoint. Pre-dialed per connection to proxy `X.224 CR → CC` verbatim and splice **probes**; fails closed if unreachable. Empty `""` synthesizes local `X.224 CC` (`flags=0x01`) and drops probes. |
| `-psk` | `change-this-super-secret-key` | Pre-shared key (prefer `-psk-file` or `RDP_BROKER_PSK`) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-cert`, `-key` | `""`, `""` | Optional TLS PEM paths. Point to `xrdp`'s cert/key PEM pair for shared-cert **decoy parity**. If both are omitted, auto-generates and persists `./rdp-broker-cert.pem` (`0644`) and `./rdp-broker-key.pem` (`0600`) across restarts. |
| `-replay-file` | `./rdp-broker-replay.log` | Persistent **knock** replay log path. Loads unexpired entries on startup (tolerating a truncated trailing line), compacts expired entries, and syncs accepted nonces to disk. Fails loudly at startup if unwritable; `""` disables disk persistence. |
| `-allow-private` | `false` | Allow proxy egress to loopback, RFC1918/RFC4193 private, link-local, CGNAT, multicast, and unspecified targets (dev/test only; default `false` enforces default-deny egress ACL) |
| `-fec` | `10:3` | Reed-Solomon FEC shards `<data>:<parity>` delivered in the **session grant** (`0:0` disables FEC; rejects malformed, negative, `>255`, half-zero pairs, or `data+parity > 256`) |
| `-mbps` | `50` | Per-session UDP KCP rate ceiling in Mbps (`0` = unlimited, `1 Mbps = 125,000 B/s`; must be `>= 0`). Clamps client-advised rates from **health probes**. |
| `-udp-ports` | `""` | Optional UDP port-hopping range `<min>-<max>` (`1 <= min < max <= 65535`). Empty keeps single-port `3389/udp` as the DPI-stealth default; non-empty enables **hop buckets** for QoS evasion. |
| `-hop-interval` | `180s` | UDP **hop bucket** duration (`1s..3600s`, whole seconds only; grant carries `0s` when `-udp-ports` is empty) |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-admin` | `""` | Optional read-only HTTP admin listen address (e.g. `127.0.0.1:9090`). Serves `/api/v1/status` and `/api/v1/logs` with loopback `Host` header validation; fails closed on non-loopback binds unless `-admin-token` is set. |
| `-admin-token` | `""` | Optional `Authorization: Bearer <token>` secret for `-admin` (required whenever `-admin` binds a non-loopback address) |
| `-pprof` | `false` | Mount `net/http/pprof` handlers under `/debug/pprof/` on `-admin` (requires `-admin`; `/debug/pprof/` returns `404` when `false`) |

On startup, `rdp-broker-server` logs its leaf **cert pin** as `cert_pin=sha256:<64-lowercase-hex>`. Its TLS config sets `SessionTicketsDisabled: true` so authenticated TLS 1.3 flights emit zero post-handshake `NewSessionTicket` records.

### `rdp-broker-client`

| Flag | Default | Description |
|---|---|---|
| `-server` | `127.0.0.1:3389` | Server TCP+UDP **control channel** address (`host:port`) |
| `-udp` | `""` | Optional UDP **data plane** destination override (defaults to `-server`). Explicitly setting `-udp` pins that exact destination and disables port hopping regardless of the **session grant**. |
| `-socks` | `127.0.0.1:1080` | Local SOCKS5 listen address (`CONNECT` only, no auth) |
| `-psk` | `change-this-super-secret-key` | Pre-shared key (prefer `-psk-file` or `RDP_BROKER_PSK`; must match server) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-sni` | `""` | Optional TLS SNI hostname (omitted by default to match direct-IP `mstsc.exe`) |
| `-pin` | `""` | Comma-separated allowed server leaf **cert pin**(s) (`sha256:<64-hex>`; `sha256:` prefix optional, supports multi-pin rotation) |
| `-insecure` | `false` | Bypass TLS **cert pin** verification (dev/test only) |
| `-mbps` | `50` | UDP KCP rate ceiling and adaptive pacer ceiling in Mbps (`0` = unlimited and disables adaptive pacing; must be `>= 0`) |
| `-transport` | `auto` | **Transport mode**: `auto` (starts on TCP if UDP **cover handshake** RTT exceeds `max(150ms, 2.5 * tcpRTT)` or fails, while probing UDP in the background), `udp` (forces UDP primary regardless of RTT ratio), or `tcp` (skips UDP socket creation and emits zero UDP datagrams) |
| `-tui` | `auto` | Interactive Bubble Tea CLI TUI mode: `auto` (enables the full-screen dashboard when both stdout and stderr are interactive TTYs, falling back automatically to plain structured logs when piped, redirected, or scripted), `on`, or `off` |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-doctor` | `false` | Run an isolated, strictly user-triggered 6-stage **preflight check** (`TCP Dial → X.224 CR/CC → uTLS + Cert Pin → Knock + Session Grant → UDP Cover Handshake`, plus opt-in Stage 6) and exit (`0` on pass/warn, `1` on any stage failure) |
| `-doctor-target` | `""` | Optional `host:port` target for Stage 6 (`SOCKS5 Target Dial`) during `-doctor` (requires `-doctor`; omitted by default so no third-party traffic or egress ACL hits occur) |
| `-diag-out` | `""` | Optional file path to export a redacted **diagnostic bundle** JSON (`0600`, stripping `PSK` and `UDPKey`) on startup failure or clean exit |

**Fail-closed validation:** `rdp-broker-client` refuses to start or dial if both `-pin` is empty and `-insecure` is `false`, rejects invalid `-transport`, `-tui`, or `-log-level` values, and rejects `-doctor-target` when `-doctor` is not set. `rdp-broker-server` rejects `-pprof` when `-admin` is empty and rejects non-loopback `-admin` addresses when `-admin-token` is empty.

### Client Interactive TUI Hotkeys (`-tui=auto|on`)

When attached to an interactive terminal (or forced with `-tui=on`), `rdp-broker-client` renders a pure-Go dashboard with a 4-state connection banner (`CONNECTED (UDP)`, `ACTIVE ON TCP (AUTO)`, `TCP FAILOVER`, `CONNECTING` / `ERROR / BLOCKED` / `DISCONNECTED`), live RTT & throughput sparklines, active `ratePacer` rate vs. ceiling, **hop bucket** status, active SOCKS5 streams, and live logs:

| Key | Action |
|---|---|
| `m` | Cycle **transport mode** (`auto` → `udp` → `tcp`) via a clean session reconnect |
| `+` / `=` and `-` / `_` | Step `MaxMbps` ceiling in `±5 Mbps` increments live in place (`0` = unlimited) without dropping active streams |
| `r` | Force a clean tunnel reconnect |
| `l` | Toggle log level (`info` ↔ `debug`) |
| `d` | Run the isolated 6-stage **preflight check** and open the results drawer (`Esc` closes drawer) |
| `e` | Export a redacted **diagnostic bundle** JSON to `./rdp-broker-diag-<UTC>.json` (`0600`, respecting privacy mode) |
| `/` | Filter live logs (`Enter` applies filter, `Esc` clears) |
| `p` | Pause / resume log scroll (`Up` / `Down` / `PgUp` / `PgDn` scroll while paused) |
| `x` | Toggle privacy screenshot redaction (masks server host, **cert pin**, and stream target hosts on screen and in subsequent `e` exports) |
| `?` | Toggle keybinding help overlay (`?` or `Esc` closes) |
| `q` or `Ctrl+C` | Quit and restore terminal state cleanly |

## Run & Deploy

### 1. Linux `xrdp` Decoy Setup (Ubuntu/Debian, `0x1301` Parity)

Configure `xrdp` on `127.0.0.1:33890` (`port=tcp://127.0.0.1:33890` and `security_layer=tls` in `/etc/xrdp/xrdp.ini`) so `rdp-broker-server` and `xrdp` share `/etc/xrdp/cert.pem` and `/etc/xrdp/key.pem` and select the same TLS 1.3 cipher suite (`0x1301` / `TLS_AES_128_GCM_SHA256`, `JA4S = t130200_1301_a56c5b993250`):

```bash
# 1. Grant xrdp read permission to /etc/xrdp/key.pem (prevents silent non-TLS 0x0 fallback)
sudo usermod -a -G ssl-cert xrdp

# 2. Scope OpenSSL TLS 1.3 cipher preference to xrdp only (matches Go crypto/tls 0x1301)
sudo tee /etc/xrdp/openssl.cnf >/dev/null <<'EOF'
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Ciphersuites = TLS_AES_128_GCM_SHA256
EOF

sudo mkdir -p /etc/systemd/system/xrdp.service.d
sudo tee /etc/systemd/system/xrdp.service.d/openssl.conf >/dev/null <<'EOF'
[Service]
Environment=OPENSSL_CONF=/etc/xrdp/openssl.cnf
EOF

sudo systemctl daemon-reload
sudo systemctl restart xrdp
```

> **Troubleshooting `selectedProtocol=0x0`:** If `rdp-broker-server` logs `[server] WARNING: decoy returned non-TLS X.224 CC selectedProtocol=0x0 (PROTOCOL_RDP)`, `xrdp` declined TLS during `X.224`. Check `id xrdp` includes `ssl-cert`, `/etc/xrdp/key.pem` is group-readable by `ssl-cert` (`0640 root:ssl-cert`), and `/etc/xrdp/xrdp.ini` does not force `security_layer=rdp`.

### 2. VPS Server (shared-cert `xrdp` decoy parity, single-port `3389/udp` default, persisted replay log)

Open TCP `3389` and UDP `3389` in the VPS firewall and run `rdp-broker-server-linux-amd64` with read access to `/etc/xrdp/cert.pem` and `/etc/xrdp/key.pem`:

```bash
# Store secret outside process args (chmod 0600 /etc/rdp-broker/psk)
umask 077
printf '%s\n' "replace-with-a-strong-random-psk" > /etc/rdp-broker/psk

# Start on single-port 3389/udp DPI-stealth default, sharing xrdp's TLS cert/key
./bin/rdp-broker-server-linux-amd64 \
  -listen :3389 \
  -fallback 127.0.0.1:33890 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -replay-file /var/lib/rdp-broker/rdp-broker-replay.log \
  -fec 10:3 \
  -mbps 50
```

- **Secret via environment:** alternatively export `RDP_BROKER_PSK` in a root-only systemd `EnvironmentFile` and omit `-psk` / `-psk-file`.
- **Opt-in QoS-evasion port hopping:** if a corridor throttles sustained `3389/udp` flows, open the UDP range in the VPS firewall and pass `-udp-ports 40000-40999 -hop-interval 180s` (Go binds and closes hopped sockets in-process without root `iptables` rules).
- **Private egress protection:** `-allow-private` defaults to `false`, blocking proxy `CONNECT` targets that resolve to loopback (`127.0.0.1`/`::1`), RFC1918/RFC4193 private networks, CGNAT (`100.64.0.0/10`), or link-local metadata (`169.254.169.254`) while still allowing the server's own local `-fallback` **decoy** socket.

### 3. Client (pinned leaf certificate & transport mode)

Copy the `sha256:<hex>` **cert pin** logged by `rdp-broker-server` (which matches `xrdp`'s leaf certificate when shared):

```bash
export RDP_BROKER_PSK="replace-with-a-strong-random-psk"
export PIN="sha256:<64-hex-from-server-log>"

./bin/rdp-broker-client \
  -server 203.0.113.10:3389 \
  -socks 127.0.0.1:1080 \
  -pin "$PIN" \
  -transport auto \
  -mbps 50

curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

- **Asymmetric slow-UDP paths:** default `-transport auto` compares initial UDP **cover handshake** RTT against TCP **control channel** RTT and automatically starts on TCP if UDP is `> max(150ms, 2.5 * tcpRTT)`, keeping background UDP probes active to upgrade if UDP recovers. Use `-transport udp` to force UDP primary or `-transport tcp` to emit zero UDP packets.
- **Domain / SNI deployment:** add `-sni rdp.example.com` when connecting through a hostname; keep `-sni` omitted (`""`) for direct-IP connections.
- **Zero-downtime cert rotation:** pass both old and new pins as `-pin "sha256:<old>,sha256:<new>"` on clients before swapping the shared `-cert`/`-key` PEM pair on `xrdp` and `rdp-broker-server`.
- **Layered preflight check & diagnostic bundle:** run an isolated 6-stage check without starting a SOCKS5 listener or emitting ambient traffic:
  ```bash
  # Stages 1-5 only (TCP -> X.224 -> uTLS+pin -> knock+grant -> UDP cover handshake)
  ./bin/rdp-broker-client -doctor -server 203.0.113.10:3389 -pin "$PIN"

  # Opt-in Stage 6 (also verifies end-to-end SOCKS5 proxy stream dial to target)
  ./bin/rdp-broker-client -doctor -doctor-target example.com:443 -server 203.0.113.10:3389 -pin "$PIN"

  # Export redacted diagnostic bundle JSON (0600, PSK/UDPKey stripped) on exit/failure
  ./bin/rdp-broker-client -server 203.0.113.10:3389 -pin "$PIN" -tui=off -diag-out ./rdp-broker-diag.json
  ```
- **Local smoke / failover testing:** pass `-allow-private` on the local test server, `-insecure` only in dev/test, `-transport tcp` for zero-UDP testing, or `-udp 127.0.0.1:1` on the client to pin a dead UDP port (`1.2s` `SYN` **cover handshake** timeout).

### 4. Headless Server Loopback Admin & Profiling (`-admin`, `-admin-token`, `-pprof`)

Enable `-admin 127.0.0.1:9090` on `rdp-broker-server` to expose strictly read-only JSON telemetry and recent ring-buffer logs (`PSK` and private keys are never exposed):

```bash
# On VPS: bind admin strictly to loopback (add -pprof only when profiling)
./bin/rdp-broker-server-linux-amd64 \
  -listen :3389 \
  -fallback 127.0.0.1:33890 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -log-level info \
  -admin 127.0.0.1:9090
```

Inspect live server state over SSH without restarting the daemon:

```bash
# Option A: query directly inside an SSH session
ssh user@vps 'curl -sS http://127.0.0.1:9090/api/v1/status'
ssh user@vps 'curl -sS "http://127.0.0.1:9090/api/v1/logs?level=warn&limit=50"'

# Option B: forward loopback admin port over SSH local port forwarding
ssh -N -L 9090:127.0.0.1:9090 user@vps
curl -sS http://127.0.0.1:9090/api/v1/status
```

- **Bearer auth & non-loopback safety:** pass `-admin-token <secret>` to require `Authorization: Bearer <secret>` on all admin requests (`-admin` refuses non-loopback binds unless `-admin-token` is set, and loopback binds validate a loopback `Host` header).
- **`pprof` double-gating:** `/debug/pprof/` returns `404` unless **both** `-admin` and `-pprof` are enabled (e.g. `go tool pprof http://127.0.0.1:9090/debug/pprof/goroutine`).

## Test

Run from repo root (`powershell.exe` on Windows):

```powershell
# Fast pre-commit checks (PS syntax, gofmt, glossary avoided-terms check, go vet, dead-export check, unit + fuzz seeds)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Fast

# Full suite (includes internal/e2e packet-impairment & goroutine-leak tests)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1

# Full suite + cross-compiled Windows/Linux amd64 binaries + live CLI loopback smoke test (-doctor, -admin, non-TTY -tui=auto)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Smoke

# Native Go Fuzz* bursts across internal/proto, internal/transport, internal/server (default -FuzzTime 3s per target)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Fuzz

# Race detector sweep (requires CGO + gcc on PATH on Windows, or run inside WSL/Linux)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Race
```

Or directly with Go:

```bash
go vet ./...
go test -count=1 ./...        # unit + package-contract + CLI + full-stack e2e + impairment + leak + fuzz seeds
go test -v ./internal/e2e     # full-stack SOCKS5, Win11 SChannel, decoy parity, UDP v4, impairment, leak, preflight, admin
go test -race -count=1 ./...  # race detector (requires CGO / gcc)
```

- **`internal/cli`, `internal/obs`, `internal/proto` & `cmd/{server,client}`:** Win11 25H2 `ClientHello` fixture diff (`JA3`/`JA4`), structural `X.224 CR`/`CC` parsing, full-`ClientHello`-bound **knock**, **cert pin** matching, 48-byte v3 **session grant** & `ParseFEC`, `ResolvePSK`, log redaction, `-tui`/`-doctor`/`-diag-out`/`-log-level`/`-admin`/`-admin-token`/`-pprof` CLI validation, and wire `Fuzz*` targets.
- **`internal/tui`:** deterministic Bubble Tea `Update`/`View` state-machine coverage for the 4-state banner, every hotkey (`m`, `+`/`-`, `r`, `l`, `d`, `e`, `/`, `p`, `x`, `?`, `q`), privacy redaction, and terminal resize.
- **`internal/transport`:** 20-byte `MS-RDPEUDP`-shaped UDP framing (`PSK`-masked `snSourceAck`, `12 B` nonce, 9-byte AEAD AAD, `0x00`/`0x01` inner frame tags, `0..128 B` / `0..16 B` size-adaptive tail padding, `4 MiB` socket buffers, `SYN`/`SYN+ACK`/`ACK`/`DATA`), `ServerUDPRouter` `[bucket-1, bucket, bucket+1]` ref-counted pool & NAT-safe reply routing, `minRTT`-relative `ratePacer`, `effectiveServerRate`, `FailoverRouter` mode selection/anti-flap recovery, and wire `Fuzz*` targets.
- **`internal/server` & `internal/e2e`:** drives real `server.Server` ↔ `client.Client` pairs over loopback TCP/UDP via SOCKS5 against an in-process HTTP origin, a strict `xrdp`-like **decoy**, and an in-process UDP packet-impairment proxy (packet loss, reordering, latency spikes, NAT rebinding, UDP blackhole failover/recovery), plus lifecycle goroutine-leak checks, `replayGuard` failure-reason attribution, `-admin`/`-pprof` HTTP enforcement, `RunPreflight`, redacted **diagnostic bundle** export, and replay `Fuzz*` targets.

## Wire Contracts (v4)

1. **Win11 25H2 `X.224`, Decoy-Proxied `X.224`, SChannel `ClientHello`, and Bound `Knock`:**
   - **Client `X.224 CR`:** 19-byte template matching captured Windows 11 25H2 `mstsc.exe` (`10.0.26100.8875`): `TPKT (03 00 00 13)`, `X.224 CR (0e e0 00 00 00 00 00)`, `RDP_NEG_REQ (01 00 08 00 0b 00 00 00)` requesting `PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX` (`0x0000000b`).
   - **Decoy-proxied `X.224`:** when `-fallback` is configured, `controlGate` pre-dials the **decoy** on every incoming TCP connection, structurally validates any compliant `X.224 CR` (supporting `Cookie: mstshash=...` / `msts=...`, `RDP_NEG_REQ`, and optional 36-byte `RDP_CORRELATION_INFO`), proxies `X.224 CR` to the **decoy**, and forwards the **decoy**'s `X.224 CC` verbatim (logging a clear warning if the **decoy** replies with non-TLS `selectedProtocol=0x0`). If dialing or exchanging `X.224` with `-fallback` fails, the server logs the error and closes the connection immediately (fail-closed). When `-fallback ""`, the server synthesizes local `X.224 CC` (`flags=0x01`, `selectedProtocol=0x01`). Clients accept any TLS-carrying `selectedProtocol` (`0x01`, `0x02`, or `0x08`).
   - **Win11 25H2 SChannel `ClientHello` (`Win11SChannelSpec`):** TLS record version `0x0301`, handshake version `0x0303`, 32-byte CSPRNG `legacy_session_id`, compression `[0x00]`, zero GREASE, zero ALPN, SNI (`0`) prepended only when `-sni` is non-empty, exact 20 cipher suites (excluding `TLS_CHACHA20_POLY1305_SHA256` `0x1303`: `0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f`), and exact 10 extensions in wire order `[43, 13, 35, 10, 11, 51, 49, 23, 65281, 45]` (`supported_versions` `[0x0304, 0x0303, 0x0302, 0x0301]`, 12 RSA-PSS-first `signature_algorithms` `[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603]`, `session_ticket`, `supported_groups` `[X25519, CurveP256, CurveP384]`, `ec_point_formats` `[0x00]`, 3-group `key_share`, `post_handshake_auth` `49`, `extended_master_secret`, `renegotiation_info`, `psk_key_exchange_modes` `[0x01]`). Direct-IP **fidelity baseline**: `JA3 = 97fdf2ec3a65cf52e01241699b677063`, `JA4 = t13i201000_2b729b4bf6f3_36bf25f296df`.
   - **Full-`ClientHello`-bound `ClientHello.Random` Knock:** client runs `BuildHandshakeState`, computes `helloDigest = SHA256(ClientHelloHandshake)` with `Random` (`[6:38]`) zeroed, injects the 32-byte **knock** `[12B nonce] || [8B big-endian UTC unix timestamp XOR HMAC-SHA256(PSK, "mask", nonce)[:8]] || [12B HMAC-SHA256(PSK, "auth", nonce, rawTS, helloDigest)[:12]]`, and re-marshals `ClientHello` preserving `SessionId` and `KeyShare`s.
   - **Verification, TLS parity & splice:** `replayGuard` enforces `±30s` clock skew (`KnockSkew`, `60s` expiry cutoff) and persists nonces to `-replay-file` with durable sync before accepting. On a valid **knock**, the server closes its idle pre-dialed **decoy** socket and completes `tls.Server` (`SessionTicketsDisabled: true`, sharing `xrdp`'s cert/key PEM and matching `0x1301` `JA4S = t130200_1301_a56c5b993250` when `xrdp` uses `Ciphersuites = TLS_AES_128_GCM_SHA256`). On a missing, tampered, stale, or replayed **knock**, `controlGate` forwards the buffered `ClientHello` to the already-past-`X.224` **decoy** socket with zero extra dial or `X.224` RTT, bounded by `MaxPendingConns = 64` (`8s` pre-auth deadline), `MaxFallbackConns = 128`, and `FallbackIdleTimeout = 5m`.
   - Client verifies `sha256(rawCerts[0])` against `-pin` before reading the **session grant**.

2. **48-byte v3 Session Grant (server → client inside TLS, all multi-byte fields big-endian):**

   | Offset | Size | Field | Notes |
   |---|---|---|---|
   | `0` | `1B` | `Version` | Must equal `3` (`GrantVersion`); clients reject any other version |
   | `1..3` | `3B` | `Flags` | Bit 0 = `GrantFlagUDP` (`0x01`), Bit 1 = `GrantFlagHop` (`0x02`) |
   | `4..7` | `4B` | `SessionID` | Ephemeral UDP session identifier |
   | `8..39` | `32B` | `UDPKey` | ChaCha20-Poly1305 key & HMAC key for hop derivation |
   | `40` | `1B` | `FECData` | Reed-Solomon data shards (`0..255`) |
   | `41` | `1B` | `FECParity` | Reed-Solomon parity shards (`0..255`; half-zero rejected, `FECData + FECParity <= 256`) |
   | `42..43` | `2B` | `PortMin` | Hop range start (`0` when hopping disabled) |
   | `44..45` | `2B` | `PortMax` | Hop range end (`0` when hopping disabled) |
   | `46..47` | `2B` | `HopSeconds` | Hop bucket duration in seconds (`1..3600` when `GrantFlagHop` set, else `0`) |

3. **20-byte `MS-RDPEUDP`-Shaped UDP Data Plane, `SYN` Cover Handshake & Size-Adaptive Padding:**
   - **Wire datagram:** `[4B maskedSnSourceAck][2B ReceiveWindowSize (0x0400)][2B uFlags][12B randomNonce][ChaCha20-Poly1305(plaintext)]`.
     - `uFlags`: `0x0001` (`SYN`), `0x0003` (`SYN|ACK`), `0x0002` (`ACK`), `0x0008` (`DATA`).
     - `maskedSnSourceAck = SessionID ^ HMAC-SHA256(PSK, "udp-sid" || uFlags_be16 || randomNonce)[:4]` (O(1) server lookup without exposing static `SessionID` bytes).
     - 12-byte AEAD nonce = `[8:20]` (`randomNonce`); 9-byte AEAD AAD = `[maskedSnSourceAck || ReceiveWindowSize || uFlags || dir]` where `dir` (`0x01` client→server, `0x02` server→client) is bound implicitly without a cleartext direction byte.
     - Plaintext = `[2B big-endian payloadLen][payload][padLen random bytes]`, with size-adaptive `padLen` sampled uniformly per packet: `0..128 B` when `len(payload) < 1000 B`, and `0..16 B` when `len(payload) >= 1000 B`.
     - Inside `uFlags = 0x0008` (`DATA`) payloads (v4 wire bump), byte `0` is an encrypted inner frame tag: `0x00` wraps a KCP/FEC frame, while `0x01` carries an out-of-band **health probe**.
   - **1-RTT Cover Handshake:** before starting KCP, `clientUDPConn.Handshake` sends an authenticated `SYN` (`0x0001` with `0..32 B` random cover payload), retries once at `600ms`, and times out at `1.2s` (non-fatal fallback to the warm TCP **control channel**). `ServerUDPRouter` verifies masked `SessionID` + AEAD tag (dropping unauthenticated/unknown `SYN`s silently with zero amplification), binds `(replySocket, remoteAddr)`, and answers with `SYN|ACK` (`0x0003`). Client replies with `ACK` (`0x0002`) and starts KCP+FEC; server promotes on `ACK` or first valid `DATA` packet.
   - **Socket Buffers & KCP/FEC (`tuneKCP`):** all client, server base, and **hop bucket** UDP sockets request `4 MiB` `SO_RCVBUF` and `SO_SNDBUF` (best-effort). KCP runs with `SetStreamMode(true)`, `SetWriteDelay(false)`, `SetNoDelay(1, 10, 2, 0)` (congestion control enabled `nc=0`, `10ms` interval, `fastresend=2`), `SetWindowSize(512, 512)`, `SetMtu(1240)`, `SetACKNoDelay(true)`, and `smux` v2 (`KeepAliveDisabled: true` on UDP).

4. **Out-of-Band Encrypted UDP Health Probes, `minRTT`-Relative Pacing & Adaptive Transport Mode:**
   - **Out-of-band probe frame (`0x01` under `uFlags = 0x0008`):** `[1B 0x01][8B big-endian timestampNs][4B big-endian uint32 advisedRateBps]` (13 bytes payload before AEAD + `0..128 B` tail pad). `ServerUDPRouter` validates the AEAD tag, applies `effectiveServerRate(serverCeilingBps, advisedRateBps)` via `rateGuard`, updates the return `(replySocket, remoteAddr)`, and echoes `(timestampNs, advisedRateBps)` directly without touching KCP or `smux` (`< 50 B/s` overhead).
   - **Jittered intervals (CSPRNG):** `1.5s–4.0s` while UDP is active (open stream or stream opened within last `10s`), `10s–30s` when idle, `6s–14s` while routed on TCP fallback; probe timeout `max(1200ms, failoverThreshold(minRTT) + 300ms)`.
   - **`minRTT`-relative failover & `ratePacer`:** `FailoverRouter` seeds `minRTT` from the initial **cover handshake** (or first healthy probe) and updates it on any lower valid RTT:
     - **Rate step-down / recovery (`-mbps > 0`):** 2 consecutive probes with `rtt > minRTT + max(80ms, minRTT/2)` step rate down by `× 0.7` (floor `min(ceiling, max(ceiling/5, 125_000))`); 3 consecutive probes with `rtt < minRTT + max(40ms, minRTT/4)` step up by `+10%` of ceiling.
     - **UDP → TCP failover:** 2 consecutive probe failures/timeouts or `rtt > max(600ms, minRTT*2.5 + 200ms)` shifts new streams to the TCP **control channel**.
     - **TCP → UDP recovery:** 2 consecutive healthy probes `< max(400ms, minRTT*1.8 + 100ms)` return to UDP. Under `-transport auto` where TCP started due to slow UDP (`udpRTT > max(150ms, 2.5 * tcpRTT)`), returning to UDP requires 3 consecutive healthy probes under both `failoverRecoverThreshold(minRTT)` and `85%` of `max(150ms, 2.5 * tcpRTT)` to prevent oscillation.

5. **UDP Port Hopping Schedule (Opt-In `-udp-ports`):**
   - Single-port `3389/udp` (matching `-listen`) is the default when `-udp-ports` is omitted.
   - When `-udp-ports` is configured:
     - `bucket = uint64(now.UTC().Unix()) / uint64(HopSeconds)`
     - `port = PortMin + uint16(BE64(HMAC-SHA256(UDPKey, "udp-hop" || BE64(bucket))[0:8]) % uint64(PortMax - PortMin + 1))`
   - `ServerUDPRouter` maintains a ref-counted `hopPool` over `[bucket-1, bucket, bucket+1]` (`200ms` rotator tick, acquiring new ports before releasing expired ones, skipping `basePort`) and replies from the exact hop socket each authenticated datagram arrived on. Client uses one local ephemeral UDP socket and rotates server destination ports per `WriteTo` across `SYN`, `ACK`, and `DATA` (unless `-udp` is explicitly pinned).

## License

MIT — see [LICENSE](LICENSE).
