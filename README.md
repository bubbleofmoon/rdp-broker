# rdp-broker

An RDP-shaped (`mstsc` / port `3389/tcp`) **emulated endpoint** tunnel over TCP/TLS with a local SOCKS5 front end, single-line `rdpbroker://` share links (`-print-link`, `-link`), fail-closed TLS **cert pinning**, Windows 11 25H2 SChannel `ClientHello` shaping, full-`ClientHello`-bound **knocks** with persistent replay protection, **decoy**-proxied `X.224` with shared-cert **decoy parity**, `smux` stream multiplexing with padded SOCKS5 headers, default-deny server egress ACL, structured `log/slog` observability, a pure-Go Bubble Tea client CLI TUI (`-tui`), a built-in latency/bandwidth speed test (`-speedtest`, TUI `s`), a 5-stage **preflight check** (`-doctor`), redacted **diagnostic bundle** export (`-diag-out`), and opt-in loopback server admin/pprof endpoints (`-admin`, `-pprof`).

> **Wire format (v4 TCP-only):** `rdp-broker` runs exclusively over TCP (`3389/tcp` default), carrying an 8-byte `GrantVersion = 4` **session grant** inside the authenticated TLS **control channel** followed by `smux` v2 multiplexed SOCKS5 streams. Emitting zero UDP datagrams matches stock Linux `xrdp` behavior (`3389/tcp` only) and eliminates carrier-throttled UDP paths.

```
 SOCKS5 client 鈹€鈹€鈻?rdp-broker-client 鈹€鈹€鈻?Control channel (TCP): X.224 CR/CC + uTLS (Win11 25H2 + bound Random knock) + smux
                                                                  鈹?                                                           rdp-broker-server 鈹€鈹€鈹攢鈹€ valid knock: shared-cert TLS (no NewSessionTicket) + 8B v4 grant + smux
                                                                               鈹斺攢鈹€ probe/replay: pre-dialed decoy X.224 + immediate splice (xrdp)
```

## Layout

| Path | Purpose |
|---|---|
| `internal/cli/` | Credential & link loaders (`psk.go`, `link.go`): `-psk-file` > `-psk` > `RDP_BROKER_PSK` and `-link-file` > `-link` > `RDP_BROKER_LINK` |
| `internal/obs/` | `log/slog` structured logging (`obs.go`), bounded 1,000-entry ring buffer, dynamic level switching, non-blocking TUI log subscriptions, and secret/privacy redaction (`redact.go`) |
| `internal/proto/` | Win11 25H2 `X.224 CR`/`CC` templates & structural parsers (`rdp.go`), SChannel `uTLS` profile (`tls_profile.go`), **control channel** handshake (`control.go`), **cert pin** (`pin.go`), single-line `rdpbroker://` share link parser/formatter (`link.go`), 8-byte v4 **session grant** (`grant.go`), SOCKS5 framing (`socks5.go`), and wire `Fuzz*` targets (`fuzz_test.go`) |
| `internal/transport/` | TCP `smux` v2 session management (`session.go`) and pooled bidirectional relay (`relay.go`) |
| `internal/server/` | TCP listener (`server.go`), `controlGate` pre-auth bounds/decoy `X.224` proxy & `selectedProtocol=0x0` diagnostic (`control_gate.go`), persistent `replayGuard` with typed failure attribution (`replay.go`), auto/shared TLS cert lifecycle (`cert.go`), default-deny private egress ACL (`egress.go`), `ServerStatusSnapshot` telemetry (`status.go`), read-only loopback `-admin` + `-pprof` HTTP server (`admin.go`), and replay `Fuzz*` targets (`fuzz_test.go`) |
| `internal/client/` | Fail-closed **cert pin** check, TCP **control channel** RTT measurement, `DialContext`, live `Reconnect` (`client.go`), `ClientStatusSnapshot` telemetry (`telemetry.go`), isolated 5-stage **preflight check** (`preflight.go`), built-in latency & download/upload speed test (`speedtest.go`), redacted **diagnostic bundle** export (`diag.go`), and SOCKS5 listener |
| `internal/tui/` | Pure-Go Bubble Tea + Lip Gloss interactive CLI dashboard (`mode.go`, `model.go`, `view.go`, `sparkline.go`) with `-tui=auto|on|off` TTY auto-detection |
| `internal/e2e/` | Loopback end-to-end suite (SOCKS5, Win11 SChannel, **decoy parity**, ACL, goroutine-leak teardown `leak_test.go`, `preflight_test.go`, `server_admin_test.go`, `telemetry_test.go`) |
| `cmd/{server,client}` | CLI binaries (`rdp-broker-server`, `rdp-broker-client`) and flag/PSK/doctor/startup validation tests |

## Build

Prebuilt `CGO_ENABLED=0` binaries for **Windows (`amd64`)**, **macOS (`arm64` Apple Silicon & `amd64` Intel)**, and **Linux (`amd64` & `arm64`)** plus `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/bubbleofmoon/rdp-broker/releases).

To build from source, Go `1.27.4+` (matching `go.mod`) is required. Run from the repository root:

```bash
# Native build
go build -o bin/rdp-broker-server ./cmd/server
go build -o bin/rdp-broker-client ./cmd/client

# Cross-compile Linux amd64 VPS server + Windows / macOS clients
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o bin/rdp-broker-server-linux-amd64 ./cmd/server
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o bin/rdp-broker-client-windows-amd64.exe ./cmd/client
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o bin/rdp-broker-client-darwin-arm64 ./cmd/client
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -o bin/rdp-broker-client-darwin-amd64 ./cmd/client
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
| `-listen` | `:3389` | TCP **control channel** listen address |
| `-fallback` | `127.0.0.1:33890` | Real `xrdp`/RDP **decoy** endpoint. Pre-dialed per connection to proxy `X.224 CR 鈫?CC` verbatim and splice **probes**; fails closed if unreachable. Empty `""` synthesizes local `X.224 CC` (`flags=0x01`) and drops probes. |
| `-psk` | `change-this-super-secret-key` | Pre-shared key (prefer `-psk-file` or `RDP_BROKER_PSK`) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-cert`, `-key` | `""`, `""` | Optional TLS PEM paths. Point to `xrdp`'s cert/key PEM pair for shared-cert **decoy parity**. If both are omitted, auto-generates and persists `./rdp-broker-cert.pem` (`0644`) and `./rdp-broker-key.pem` (`0600`) across restarts. |
| `-replay-file` | `./rdp-broker-replay.log` | Persistent **knock** replay log path. Loads unexpired entries on startup (tolerating a truncated trailing line), compacts expired entries, and syncs accepted nonces to disk. Fails loudly at startup if unwritable; `""` disables disk persistence. |
| `-allow-private` | `false` | Allow proxy egress to loopback, RFC1918/RFC4193 private, link-local, CGNAT, multicast, and unspecified targets (dev/test only; default `false` enforces default-deny egress ACL) |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-admin` | `""` | Optional read-only HTTP admin listen address (e.g. `127.0.0.1:9090`). Serves `/api/v1/status` and `/api/v1/logs` with loopback `Host` header validation; fails closed on non-loopback binds unless `-admin-token` is set. |
| `-admin-token` | `""` | Optional `Authorization: Bearer <token>` secret for `-admin` (required whenever `-admin` binds a non-loopback address) |
| `-pprof` | `false` | Mount `net/http/pprof` handlers under `/debug/pprof/` on `-admin` (requires `-admin`; `/debug/pprof/` returns `404` when `false`) |
| `-print-link` | `""` | Print a single-line `rdpbroker://<psk>@<host>:<port>?pin=<hex>` share link for `<host[:port]>` (inheriting `-listen` port if omitted) to stdout and exit `0` |

On startup, `rdp-broker-server` logs its leaf **cert pin** as `cert_pin=sha256:<64-lowercase-hex>`. Its TLS config sets `SessionTicketsDisabled: true` so authenticated TLS 1.3 flights emit zero post-handshake `NewSessionTicket` records.

### `rdp-broker-client`

| Flag | Default | Description |
|---|---|---|
| `-link` | `""` | Single-line `rdpbroker://` share link (prefer `-link-file` or `RDP_BROKER_LINK`; cannot combine with `-server`/`-pin`/`-sni`/`-psk`/`-psk-file`/`-insecure`) |
| `-link-file` | `""` | Path to file containing `rdpbroker://` share link (overrides `-link` and `RDP_BROKER_LINK`) |
| `-server` | `127.0.0.1:3389` | Server TCP **control channel** address (`host:port`) |
| `-socks` | `127.0.0.1:1080` | Local SOCKS5 listen address (`CONNECT` only, no auth) |
| `-psk` | `change-this-super-secret-key` | Pre-shared key (prefer `-psk-file` or `RDP_BROKER_PSK`; must match server) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-sni` | `""` | Optional TLS SNI hostname (omitted by default to match direct-IP `mstsc.exe`) |
| `-pin` | `""` | Comma-separated allowed server leaf **cert pin**(s) (`sha256:<64-hex>`; `sha256:` prefix optional, supports multi-pin rotation) |
| `-insecure` | `false` | Bypass TLS **cert pin** verification (dev/test only) |
| `-tui` | `auto` | Interactive Bubble Tea CLI TUI mode: `auto` (enables the full-screen dashboard when both stdout and stderr are interactive TTYs, falling back automatically to plain structured logs when piped, redirected, or scripted), `on`, or `off` |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-doctor` | `false` | Run an isolated, strictly user-triggered 5-stage **preflight check** (`TCP Dial 鈫?X.224 CR/CC 鈫?uTLS + Cert Pin 鈫?Knock + Session Grant`, plus opt-in Stage 5) and exit (`0` on pass, `1` on any stage failure) |
| `-doctor-target` | `""` | Optional `host:port` target for Stage 5 (`SOCKS5 Target Dial`) during `-doctor` (requires `-doctor`; omitted by default so no third-party traffic or egress ACL hits occur) |
| `-speedtest` | `false` | Run the built-in 4-phase HTTP/2 latency and download/upload throughput test over the tunnel and exit (`0` on pass, `1` on failure) |
| `-speedtest-bytes` | `10000000` | Single-stream download byte count for `-speedtest` (requires `-speedtest`) |
| `-speedtest-dl-url` | `https://speed.cloudflare.com/__down?bytes={bytes}` | Download URL template for `-speedtest` (`{bytes}` placeholder) |
| `-speedtest-ul-url` | `https://speed.cloudflare.com/__up` | Upload POST URL for `-speedtest` |
| `-speedtest-latency-url` | `https://cp.cloudflare.com/generate_204` | Latency probe URL for `-speedtest` |
| `-speedtest-no-upload` | `false` | Skip the upload phase during `-speedtest` |
| `-diag-out` | `""` | Optional file path to export a redacted **diagnostic bundle** JSON (`0600`, stripping `PSK` and connection links) on startup failure or clean exit |

**Fail-closed validation:** `rdp-broker-client` refuses to start or dial if both `-pin` (or `-link`) is empty and `-insecure` is `false`, rejects mixing a link with `-server`/`-pin`/`-sni`/`-psk`/`-psk-file`/`-insecure`, rejects combining `-doctor` with `-speedtest`, rejects invalid `-tui` or `-log-level` values, and rejects `-doctor-target` / `-speedtest-*` when their parent mode flag is not set. `rdp-broker-server` rejects `-pprof` when `-admin` is empty and rejects non-loopback `-admin` addresses when `-admin-token` is empty.

### Client Interactive TUI Hotkeys (`-tui=auto|on`)

When attached to an interactive terminal (or forced with `-tui=on`), `rdp-broker-client` renders a pure-Go dashboard with a 4-state connection banner (`CONNECTED (TCP)`, `CONNECTING`, `ERROR / BLOCKED`, `DISCONNECTED`), live TCP RTT & throughput sparklines, active & recent SOCKS5 streams, and live logs:

| Key | Action |
|---|---|
| `r` | Force a clean tunnel reconnect |
| `l` | Toggle log level (`info` 鈫?`debug`) |
| `d` | Run the isolated 5-stage **preflight check** and open the results drawer (`Esc` closes drawer) |
| `s` | Run the built-in 4-phase **latency & speed test** overlay (`Esc` cancels while running, or closes when finished) |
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

### 2. VPS Server (shared-cert `xrdp` decoy parity, `3389/tcp`, persisted replay log)

Open TCP `3389` in the VPS firewall (enabling Linux `bbr` TCP congestion control is recommended for WAN throughput) and run `rdp-broker-server-linux-amd64` with read access to `/etc/xrdp/cert.pem` and `/etc/xrdp/key.pem`:

```bash
# Store secret outside process args (chmod 0600 /etc/rdp-broker/psk)
umask 077
printf '%s\n' "replace-with-a-strong-random-psk" > /etc/rdp-broker/psk

# Start on 3389/tcp sharing xrdp's TLS cert/key
./bin/rdp-broker-server-linux-amd64 \
  -listen :3389 \
  -fallback 127.0.0.1:33890 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -replay-file /var/lib/rdp-broker/rdp-broker-replay.log
```

- **Secret via environment:** alternatively export `RDP_BROKER_PSK` in a root-only systemd `EnvironmentFile` and omit `-psk` / `-psk-file`.
- **Private egress protection:** `-allow-private` defaults to `false`, blocking proxy `CONNECT` targets that resolve to loopback (`127.0.0.1`/`::1`), RFC1918/RFC4193 private networks, CGNAT (`100.64.0.0/10`), or link-local metadata (`169.254.169.254`) while still allowing the server's own local `-fallback` **decoy** socket.

### 3. Client (one-line share link or explicit pin)

Generate a one-line `rdpbroker://` share link on the VPS without leaking secrets into daemon logs:

```bash
./bin/rdp-broker-server-linux-amd64 \
  -listen :3389 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -print-link 203.0.113.10
```

Then connect from Windows, macOS, or Linux using `RDP_BROKER_LINK` (or `-link-file` / `-link`):

```bash
export RDP_BROKER_LINK="rdpbroker://<psk>@203.0.113.10:3389?pin=<64-hex>"
./bin/rdp-broker-client -socks 127.0.0.1:1080

# Built-in 5-stage preflight check and 4-phase speed & latency test (reports MB/s + Mbps)
./bin/rdp-broker-client -doctor
./bin/rdp-broker-client -speedtest

curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

Or connect with explicit `-server`, `-pin`, and `RDP_BROKER_PSK`:

```bash
export RDP_BROKER_PSK="replace-with-a-strong-random-psk"
export PIN="sha256:<64-hex-from-server-log>"

./bin/rdp-broker-client \
  -server 203.0.113.10:3389 \
  -socks 127.0.0.1:1080 \
  -pin "$PIN"
```

- **Domain / SNI deployment:** add `-sni rdp.example.com` (or `&sni=rdp.example.com` in the link) when connecting through a hostname; omit SNI for direct-IP connections.
- **Zero-downtime cert rotation:** pass comma-separated pins (`-pin "sha256:<old>,sha256:<new>"` or `?pin=<old>,<new>`) on clients before swapping the shared `-cert`/`-key` PEM pair on `xrdp` and `rdp-broker-server`.
- **Layered preflight check, speedtest & diagnostic bundle:** run isolated checks without starting a SOCKS5 listener:
  ```bash
  # Stages 1-4 only (TCP -> X.224 -> uTLS+pin -> knock+grant)
  ./bin/rdp-broker-client -doctor -server 203.0.113.10:3389 -pin "$PIN"

  # Opt-in Stage 5 (also verifies end-to-end SOCKS5 proxy stream dial to target)
  ./bin/rdp-broker-client -doctor -doctor-target example.com:443 -server 203.0.113.10:3389 -pin "$PIN"

  # Export redacted diagnostic bundle JSON (0600, PSK and link stripped) on exit/failure
  ./bin/rdp-broker-client -tui=off -diag-out ./rdp-broker-diag.json
  ```
- **Local smoke testing:** pass `-allow-private` on the local test server and `-insecure` only in dev/test.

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

# Full suite (includes internal/e2e goroutine-leak, decoy parity, ACL, and admin tests)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1

# Full suite + cross-compiled Windows/Linux amd64 binaries + live CLI loopback smoke test (-doctor, -admin, non-TTY -tui=auto)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Smoke

# Native Go Fuzz* bursts across internal/proto and internal/server (default -FuzzTime 3s per target)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Fuzz

# Race detector sweep (requires CGO + gcc on PATH on Windows, or run inside WSL/Linux)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Race
```

Or directly with Go:

```bash
go vet ./...
go test -count=1 ./...        # unit + package-contract + CLI + full-stack e2e + leak + fuzz seeds
go test -v ./internal/e2e     # full-stack SOCKS5, Win11 SChannel, decoy parity, leak, preflight, admin
go test -race -count=1 ./...  # race detector (requires CGO / gcc)
```

- **`internal/cli`, `internal/obs`, `internal/proto` & `cmd/{server,client}`:** Win11 25H2 `ClientHello` fixture diff (`JA3`/`JA4`), structural `X.224 CR`/`CC` parsing, full-`ClientHello`-bound **knock**, **cert pin** matching, single-line `rdpbroker://` URI parsing (`-print-link`, `-link`, `-link-file`, `RDP_BROKER_LINK`), 8-byte v4 **session grant**, `ResolvePSK`, log redaction, `-tui`/`-doctor`/`-speedtest`/`-diag-out`/`-log-level`/`-admin`/`-admin-token`/`-pprof` CLI validation, and wire `Fuzz*` targets.
- **`internal/tui`:** deterministic Bubble Tea `Update`/`View` state-machine coverage for the 4-state banner, every hotkey (`r`, `l`, `d`, `s`, `e`, `/`, `p`, `x`, `?`, `q`), privacy redaction, and terminal resize.
- **`internal/transport`:** `smux` v2 sessions (`ServerSession` / `ClientSession`), `ErrTargetUnreachable` preservation, half-close propagation, and pooled bidirectional relay.
- **`internal/server` & `internal/e2e`:** drives real `server.Server` 鈫?`client.Client` pairs over loopback TCP via SOCKS5 against an in-process HTTP origin and a strict `xrdp`-like **decoy**, plus lifecycle goroutine-leak checks, `replayGuard` failure-reason attribution, `-admin`/`-pprof` HTTP enforcement, `RunPreflight`, redacted **diagnostic bundle** export, and replay `Fuzz*` targets.

## Wire Contracts (v4 TCP-Only)

1. **Win11 25H2 `X.224`, Decoy-Proxied `X.224`, SChannel `ClientHello`, and Bound `Knock`:**
   - **Client `X.224 CR`:** 19-byte template matching captured Windows 11 25H2 `mstsc.exe` (`10.0.26100.8875`): `TPKT (03 00 00 13)`, `X.224 CR (0e e0 00 00 00 00 00)`, `RDP_NEG_REQ (01 00 08 00 0b 00 00 00)` requesting `PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX` (`0x0000000b`).
   - **Decoy-proxied `X.224`:** when `-fallback` is configured, `controlGate` pre-dials the **decoy** on every incoming TCP connection, structurally validates any compliant `X.224 CR` (supporting `Cookie: mstshash=...` / `msts=...`, `RDP_NEG_REQ`, and optional 36-byte `RDP_CORRELATION_INFO`), proxies `X.224 CR` to the **decoy**, and forwards the **decoy**'s `X.224 CC` verbatim (logging a clear warning if the **decoy** replies with non-TLS `selectedProtocol=0x0`). If dialing or exchanging `X.224` with `-fallback` fails, the server logs the error and closes the connection immediately (fail-closed). When `-fallback ""`, the server synthesizes local `X.224 CC` (`flags=0x01`, `selectedProtocol=0x01`). Clients accept any TLS-carrying `selectedProtocol` (`0x01`, `0x02`, or `0x08`).
   - **Win11 25H2 SChannel `ClientHello` (`Win11SChannelSpec`):** TLS record version `0x0301`, handshake version `0x0303`, 32-byte CSPRNG `legacy_session_id`, compression `[0x00]`, zero GREASE, zero ALPN, SNI (`0`) prepended only when `-sni` is non-empty, exact 20 cipher suites (excluding `TLS_CHACHA20_POLY1305_SHA256` `0x1303`: `0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f`), and exact 10 extensions in wire order `[43, 13, 35, 10, 11, 51, 49, 23, 65281, 45]` (`supported_versions` `[0x0304, 0x0303, 0x0302, 0x0301]`, 12 RSA-PSS-first `signature_algorithms` `[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603]`, `session_ticket`, `supported_groups` `[X25519, CurveP256, CurveP384]`, `ec_point_formats` `[0x00]`, 3-group `key_share`, `post_handshake_auth` `49`, `extended_master_secret`, `renegotiation_info`, `psk_key_exchange_modes` `[0x01]`). Direct-IP **fidelity baseline**: `JA3 = 97fdf2ec3a65cf52e01241699b677063`, `JA4 = t13i201000_2b729b4bf6f3_36bf25f296df`.
   - **Full-`ClientHello`-bound `ClientHello.Random` Knock:** client runs `BuildHandshakeState`, computes `helloDigest = SHA256(ClientHelloHandshake)` with `Random` (`[6:38]`) zeroed, injects the 32-byte **knock** `[12B nonce] || [8B big-endian UTC unix timestamp XOR HMAC-SHA256(PSK, "mask", nonce)[:8]] || [12B HMAC-SHA256(PSK, "auth", nonce, rawTS, helloDigest)[:12]]`, and re-marshals `ClientHello` preserving `SessionId` and `KeyShare`s.
   - **Verification, TLS parity & splice:** `replayGuard` enforces `卤30s` clock skew (`KnockSkew`, `60s` expiry cutoff) and persists nonces to `-replay-file` with durable sync before accepting. On a valid **knock**, the server closes its idle pre-dialed **decoy** socket and completes `tls.Server` (`SessionTicketsDisabled: true`, sharing `xrdp`'s cert/key PEM and matching `0x1301` `JA4S = t130200_1301_a56c5b993250` when `xrdp` uses `Ciphersuites = TLS_AES_128_GCM_SHA256`). On a missing, tampered, stale, or replayed **knock**, `controlGate` forwards the buffered `ClientHello` to the already-past-`X.224` **decoy** socket with zero extra dial or `X.224` RTT, bounded by `MaxPendingConns = 64` (`8s` pre-auth deadline), `MaxFallbackConns = 128`, and `FallbackIdleTimeout = 5m`.
   - Client verifies `sha256(rawCerts[0])` against `-pin` before reading the **session grant**.

2. **8-byte v4 Session Grant (server 鈫?client inside TLS, big-endian):**

   | Offset | Size | Field | Notes |
   |---|---|---|---|
   | `0` | `1B` | `Version` | Must equal `4` (`GrantVersion`); clients reject any other version |
   | `1..3` | `3B` | `Flags` | Reserved 24-bit flags (`0`) |
   | `4..7` | `4B` | `SessionID` | Ephemeral session identifier |

3. **Stream Multiplexing & Padded Proxy Headers (`smux` v2):**
   - Authenticated connections transition directly from the **session grant** into `smux` v2 (`KeepAliveInterval = 10s`, `KeepAliveTimeout = 30s`, `MaxReceiveBuffer = 8 MiB`, `MaxStreamBuffer = 2 MiB`).
   - Each SOCKS5 `CONNECT` stream begins with `[1B StreamTypeProxy (0x01)][SOCKS5 rawAddr][1B padLen][32..223 random padding bytes]` to smear inner TLS record sizes, followed by a 1-byte server dial-status reply (`0x00` OK, `0x01` unreachable).

## License

MIT 鈥?see [LICENSE](LICENSE).
