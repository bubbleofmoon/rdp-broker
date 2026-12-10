# rdp-broker

An RDP-shaped (`mstsc` / port `3389/tcp`) **emulated endpoint** tunnel over TCP/TLS with a local SOCKS5 front end, single-line `rdpbroker://` share links (`-print-link`, `RDP_BROKER_LINK`, `-link-file`; avoid `-link`, which exposes the PSK in `ps` process listings and shell history), fail-closed TLS **cert pinning**, Windows 11 25H2 SChannel `ClientHello` shaping, full-`ClientHello`-bound **knocks** with persistent replay protection, **decoy**-proxied `X.224` with shared-cert **decoy parity**, `smux` stream multiplexing with padded SOCKS5 headers, default-deny server egress ACL, structured `log/slog` observability, pure-Go Bubble Tea client and server TUIs (`-tui=auto|on|off`, `-attach`) with background client `-daemon` / `-stop` and OS service templates (`contrib/services/`), one-key OSC 52 **connection link** copy (`c` / `v`), a built-in latency/bandwidth speed test (`-speedtest`, TUI `s`), a 5-stage **preflight check** (`-doctor`), redacted **diagnostic bundle** export (`-diag-out`), opt-in loopback **admin API**/pprof endpoints (`-admin`, `-pprof`), and verified GitHub Releases self-updates (`-version`, `-update`, in-TUI `u`).

> **Wire format (v4 TCP-only):** `rdp-broker` runs exclusively over TCP (`3389/tcp` default), carrying an 8-byte `GrantVersion = 4` **session grant** inside the authenticated TLS **control channel** followed by `smux` v2 multiplexed SOCKS5 streams. Emitting zero UDP datagrams matches stock Linux `xrdp` behavior (`3389/tcp` only) and eliminates carrier-throttled UDP paths.

```
 SOCKS5 client 鈹€鈹€鈻?rdp-broker-client 鈹€鈹€鈻?Control channel (TCP): X.224 CR/CC + uTLS (Win11 25H2 + bound Random knock) + smux
                                                                  鈹?                                                           rdp-broker-server 鈹€鈹€鈹攢鈹€ valid knock: shared-cert TLS (no NewSessionTicket) + 8B v4 grant + smux
                                                                               鈹斺攢鈹€ probe/replay: pre-dialed decoy X.224 + immediate splice (xrdp)
```

## Layout

| Path | Purpose |
|---|---|
| `internal/adminapi/` | **Admin API** middleware (`Host` + constant-time Bearer auth, `middleware.go`), host server lifecycle (`host.go`), per-boot token generation, HTTP/NDJSON client (`client.go`, `sync.go`), JSON helpers (`http.go`), and OS-locked `0600` / NTFS owner-only zero-secret **runtime state file** leases (`state.go`) |
| `internal/autostart/` | Cross-platform OS **start-on-boot** / login service registration (macOS `launchd`, Linux `systemd --user`, Windows Task Scheduler) using `0600` / owner-only **link files** (`client.link`) (`autostart.go`, `launchd.go`, `systemd.go`, `schtasks.go`, `unsupported.go`) |
| `internal/cli/` | Unified `file > flag > env` secret/link/token loaders (`secret.go`, `psk.go`, `link.go`) and shared CLI runtime/signal/update helpers (`runtime.go`) |
| `internal/obs/` | `log/slog` structured logging (`obs.go`), bounded 1,000-entry ring buffer, dynamic level switching, non-blocking TUI log subscriptions, and secret/privacy redaction (`redact.go`) |
| `internal/proto/` | Win11 25H2 `X.224 CR`/`CC` templates & structural parsers (`rdp.go`), SChannel `uTLS` profile (`tls_profile.go`), **control channel** handshake (`control.go`), **cert pin** (`pin.go`), single-line `rdpbroker://` share link parser/formatter (`link.go`), 8-byte v4 **session grant** (`grant.go`), SOCKS5 framing (`socks5.go`), and wire `Fuzz*` targets (`fuzz_test.go`) |
| `internal/securefile/` | **Secure-file module** owning **private directory** validation/creation, exclusive OS file locks, durable replacement, and `0600` / protected owner-only NTFS DACL **owner-only file** persistence (`securefile.go`, `acl_*.go`, `lock.go`, `lock_*.go`, `replace_*.go`, `path_windows.go`) |
| `internal/transport/` | TCP `smux` v2 session management (`session.go`) and pooled bidirectional relay (`relay.go`) |
| `internal/server/` | TCP listener (`server.go`), `controlGate` pre-auth bounds/decoy `X.224` proxy & `selectedProtocol=0x0` diagnostic (`control_gate.go`), persistent `replayGuard` with typed failure attribution (`replay.go`), auto/shared TLS cert lifecycle (`cert.go`), default-deny private egress ACL (`egress.go`), `ServerStatusSnapshot` telemetry (`status.go`), loopback `-admin` + token-gated `POST /api/v1/link` + `-pprof` HTTP server (`admin.go`), and replay `Fuzz*` targets (`fuzz_test.go`) |
| `internal/client/` | Fail-closed **cert pin** check, TCP **control channel** RTT measurement, `DialContext`, live `Reconnect` (`client.go`), loopback `-daemon` **admin API** (`admin.go`), `ClientStatusSnapshot` telemetry (`telemetry.go`), isolated 5-stage **preflight check** (`preflight.go`), built-in latency & download/upload speed test (`speedtest.go`), redacted **diagnostic bundle** export (`diag.go`), and SOCKS5 listener |
| `internal/tui/` | Pure-Go Bubble Tea + Lip Gloss interactive client and server dashboards (`shell.go`, `model.go`, `view.go`, `server_model.go`, `server_view.go`, `remote_client.go`, `server_remote.go`, `update_state.go`, `sparkline.go`) with `-tui=auto|on|off` TTY/service detection and `-attach` mode |
| `internal/updater/` | GitHub Releases checker (`api.github.com` 1h `ETag` cache + `403`/`429` redirect fallback), SOCKS5-first/direct asset downloader, `SHA256SUMS.txt` & `-version` verification, and atomic binary swap (`updater.go`) |
| `internal/version/` | Build-time version metadata (`Version`, `Commit`, `BuildDate`) injected via `-ldflags` (`version.go`) |
| `internal/e2e/` | Loopback end-to-end suite (SOCKS5, Win11 SChannel, **decoy parity**, ACL, goroutine-leak teardown `leak_test.go`, `preflight_test.go`, `server_admin_test.go`, `client_daemon_test.go`, `updater_tui_test.go`, `telemetry_test.go`) |
| `contrib/install/` | Cross-platform installer scripts for Linux `systemd` servers (`install-server.sh`) and macOS/Linux/Windows clients (`install-client.sh`, `install-client.ps1`) |
| `contrib/services/` | Static OS service templates (`systemd --user`, Linux `systemd` server, macOS `launchd`, Windows Task Scheduler) and setup guide |
| `cmd/{server,client}` | CLI binaries (`rdp-broker-server`, `rdp-broker-client`) and flag/PSK/doctor/daemon/startup validation tests |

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

Both CLIs resolve the PSK in strict precedence order and fail closed if none is configured:
1. `-psk-file <path>` (reads file, trims trailing whitespace/newlines; fails startup if unreadable or empty)
2. Explicit `-psk <value>` flag (avoid on shared hosts where `/proc` or `ps` is visible)
3. `RDP_BROKER_PSK` environment variable (recommended when not using `-psk-file`)

### `rdp-broker-server`

| Flag | Default | Description |
|---|---|---|
| `-listen` | `:3389` | TCP **control channel** listen address |
| `-public-host` | `""` | Optional public `host[:port]` advertised in `/api/v1/status`, TUI header, and `rdpbroker://` **connection links** (defaults to non-wildcard `-listen` host or a non-private local interface IP) |
| `-fallback` | `127.0.0.1:33890` | Real `xrdp`/RDP **decoy** endpoint. Pre-dialed per connection to proxy `X.224 CR 鈫?CC` verbatim and splice **probes**; fails closed if unreachable. Empty `""` synthesizes local `X.224 CC` (`flags=0x01`) and drops probes. |
| `-psk` | `""` | Pre-shared key (required unless `-psk-file` or `RDP_BROKER_PSK` is set; prefer `-psk-file` or `RDP_BROKER_PSK`) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-cert`, `-key` | `""`, `""` | Optional TLS PEM paths. Point to `xrdp`'s cert/key PEM pair for shared-cert **decoy parity**. If both are omitted, auto-generates and persists `./rdp-broker-cert.pem` (`0644`) and `./rdp-broker-key.pem` (`0600` on Unix; protected owner-only NTFS DACL on Windows, re-restricted on startup if broader) across restarts. |
| `-replay-file` | `./rdp-broker-replay.log` | Persistent **knock** replay log path. Loads unexpired entries on startup (tolerating a truncated trailing line), compacts expired entries, and syncs accepted nonces to disk. Fails loudly at startup if unwritable; `""` disables disk persistence. |
| `-allow-private` | `false` | Allow proxy egress to loopback, RFC1918/RFC4193 private, link-local, CGNAT, multicast, and unspecified targets (dev/test only; default `false` enforces default-deny egress ACL) |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-tui` | `auto` | Interactive Bubble Tea server TUI mode: `auto` (launches in interactive TTYs when not running under `systemd` `INVOCATION_ID` or `TERM=dumb`, staying headless in pipes/services), `on`, or `off` |
| `-attach` | `false` | Open a zero-flag **attach session** to a running server via its **runtime state file** (or explicit `-admin` + `-admin-token`); exiting detaches without stopping the server |
| `-admin` | `""` | Optional **admin API** listen address (e.g. `127.0.0.1:9090`). Serves secret-free `GET /api/v1/status` and `/api/v1/logs`, token-gated `POST /api/v1/log-level` and `POST /api/v1/link`, requires Bearer auth across **all** routes (including loopback `GET`), and writes a `0600` **runtime state file** with an auto-generated per-boot Bearer token unless `-admin-token` is set. Refuses non-loopback binds without `-admin-token`, and wraps non-loopback binds in TLS (never plaintext HTTP). |
| `-admin-token` | `""` | Optional `Authorization: Bearer <token>` secret for `-admin` / `-attach` (prefer `-admin-token-file` or `RDP_BROKER_ADMIN_TOKEN`; auto-generated per boot when unset on loopback) |
| `-admin-token-file` | `""` | Path to file containing Bearer token for `-admin` / `-attach` (overrides `-admin-token` and `RDP_BROKER_ADMIN_TOKEN`) |
| `-admin-cert-pin` | `""` | Optional SHA-256 leaf **cert pin** (`sha256:<hex>`) for remote `-attach` over HTTPS without a local **runtime state file** |
| `-state-file` | `""` | Override server **runtime state file** path (defaults to `os.UserConfigDir()/rdp-broker/server-daemon.json` when `-admin` is set; pass `-state-file=` to disable) |
| `-pprof` | `false` | Mount `net/http/pprof` handlers under `/debug/pprof/` on `-admin` (requires `-admin` and Bearer token; `/debug/pprof/` returns `404` when `false`; `/debug/pprof/cmdline` always returns `404`) |
| `-print-link` | `""` | Print a single-line `rdpbroker://<psk>@<host>:<port>?pin=<hex>` share link for `<host[:port]>` (inheriting `-listen` port if omitted) to stdout and exit `0` |
| `-version` | `false` | Print build version, commit, and build date, and exit `0` |
| `-update` | `false` | Check GitHub Releases, verify `SHA256SUMS.txt` and `<tmp> -version`, swap the binary, and exit |
| `-no-update-check` | `false` | Disable the automatic non-blocking GitHub release check on interactive TUI startup |

On startup, `rdp-broker-server` logs its leaf **cert pin** as `cert_pin=sha256:<64-lowercase-hex>`. Its TLS config sets `SessionTicketsDisabled: true` so authenticated TLS 1.3 flights emit zero post-handshake `NewSessionTicket` records. When `-admin` is enabled and another live server owns the **runtime state file**, running `rdp-broker-server` prints a hint to run `rdp-broker-server -attach`.

### `rdp-broker-client`

| Flag | Default | Description |
|---|---|---|
| `-link` | `""` | Single-line `rdpbroker://` share link (**discouraged:** exposes the PSK in `ps` process listings and shell history; prefer `RDP_BROKER_LINK` or `-link-file`; cannot combine with `-server`/`-pin`/`-sni`/`-psk`/`-psk-file`/`-insecure`) |
| `-link-file` | `""` | Path to file containing `rdpbroker://` share link (overrides `-link` and `RDP_BROKER_LINK`) |
| `-server` | `127.0.0.1:3389` | Server TCP **control channel** address (`host:port`) |
| `-socks` | `127.0.0.1:1080` | Local SOCKS5 listen address (`CONNECT` only, no auth; non-loopback requires `-socks-allow-non-loopback`) |
| `-socks-allow-non-loopback` | `false` | Allow `-socks` to bind on non-loopback addresses without SOCKS5 authentication |
| `-psk` | `""` | Pre-shared key (required unless `-link`/`-link-file`/`RDP_BROKER_LINK` or `-psk-file`/`RDP_BROKER_PSK` is set; must match server) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-sni` | `""` | Optional TLS SNI hostname (omitted by default to match direct-IP `mstsc.exe`) |
| `-pin` | `""` | Comma-separated allowed server leaf **cert pin**(s) (`sha256:<64-hex>`; `sha256:` prefix optional, supports multi-pin rotation) |
| `-insecure` | `false` | Bypass TLS **cert pin** verification (dev/test only) |
| `-pool` | `2` | **Control channel** TCP connection pool size (`1`..`8`) |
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
| `-daemon` | `false` | Run non-forking and headlessly with a loopback **admin API** (`127.0.0.1:0` unless `-admin` is set), per-boot Bearer token, and `0600` **runtime state file** (`contrib/services/` has OS templates) |
| `-attach` | `false` | Open a zero-flag **attach session** to a running `-daemon` via its **runtime state file** (or explicit `-admin` + `-admin-token`). Multiple concurrent **attach sessions** are supported. |
| `-stop` | `false` | Discover a running `-daemon` via its **runtime state file** (or explicit `-admin` + `-admin-token`), call `POST /api/v1/shutdown`, wait for clean exit and state file removal, and exit (`1` if no daemon is running) |
| `-admin` | `""` | Loopback-only HTTP **admin API** listen address (defaults to `127.0.0.1:0` when `-daemon` is set; non-loopback binds are rejected) |
| `-admin-token` | `""` | Optional Bearer token for `-admin` / `-attach` / `-stop` (prefer `-admin-token-file` or `RDP_BROKER_ADMIN_TOKEN`; auto-generated per boot when unset on loopback) |
| `-admin-token-file` | `""` | Path to file containing Bearer token for `-admin` / `-attach` / `-stop` |
| `-state-file` | `""` | Override **runtime state file** path (defaults to `os.UserConfigDir()/rdp-broker/client-daemon.json` when `-daemon`, `-stop`, or `-attach` is used; `-state-file=` disables in `-daemon`). Never stores `PSK` or **connection links**. |
| `-autostart` | `""` | Manage OS start-on-boot client registration (`on`, `off`, `status`, `start`, or `save-link`) using macOS `launchd`, Linux `systemd --user`, or Windows Task Scheduler (reads/writes `client.link` with `0600` / owner-only ACL; rejects `-insecure`). |
| `-version` | `false` | Print build version, commit, and build date, and exit `0` |
| `-update` | `false` | Check GitHub Releases (direct / standard proxy env vars, or via `-socks`), verify `SHA256SUMS.txt` and `<tmp> -version`, swap the binary, and exit |
| `-no-update-check` | `false` | Disable the automatic non-blocking GitHub release check on interactive TUI startup |

**Fail-closed validation:** `rdp-broker-client` refuses to start or dial if both `-pin` (or `-link`) is empty and `-insecure` is `false`, rejects mixing a link with `-server`/`-pin`/`-sni`/`-psk`/`-psk-file`/`-insecure`, rejects combining `-doctor`, `-speedtest`, `-daemon`, `-attach`, `-stop`, or `-update` with incompatible modes, rejects invalid `-tui` or `-log-level` values, and rejects `-doctor-target` / `-speedtest-*` when their parent mode flag is not set. `rdp-broker-server` rejects `-pprof` when `-admin` is empty, rejects non-loopback `-admin` addresses when `-admin-token` is empty, and rejects mixing `-attach` or `-update` with server startup flags.

### Client Interactive TUI Hotkeys (`-tui=auto|on` / `-attach`)

When attached to an interactive terminal (or forced with `-tui=on`, or attached to a running daemon with `-attach`), `rdp-broker-client` renders a pure-Go dashboard with a 4-state connection banner (`CONNECTED (TCP)`, `CONNECTING`, `ERROR / BLOCKED`, `DISCONNECTED`), live TCP RTT & throughput sparklines, active & recent SOCKS5 streams, and live logs. In `-attach` mode, if the daemon restarts or stops, the banner switches to `DAEMON DISCONNECTED (retrying...)` and automatically reattaches when the daemon returns.

| Key | Action |
|---|---|
| `r` | Force a clean tunnel reconnect |
| `l` | Toggle log level (`info` 鈫?`debug`) |
| `d` | Run the isolated 5-stage **preflight check** and open the results drawer (`Esc` closes drawer) |
| `s` | Run the built-in 4-phase **latency & speed test** overlay (`Esc` cancels while running, or closes when finished) |
| `e` | Export a redacted **diagnostic bundle** JSON to `./rdp-broker-diag-<UTC>.json` (`0600`, respecting privacy mode) |
| `b` | Toggle start on boot (registers/removes macOS `launchd`, Linux `systemd --user`, or Windows Task Scheduler login service; prompts `y/N` to save `0600` `client.link` if needed) |
| `u` | Check GitHub Releases for a newer version (`y/N` confirmation; routes through the active local SOCKS5 **tunnel** when connected). Post-update: in `-attach` mode press `R` to stop the daemon for supervisor restart; in foreground mode quit & restart `rdp-broker-client`. |
| `/` | Filter live logs (`Enter` applies filter, `Esc` clears) |
| `p` | Pause / resume log scroll (`Up` / `Down` / `PgUp` / `PgDn` scroll while paused) |
| `x` | Toggle privacy screenshot redaction (masks server host, **cert pin**, and stream target hosts on screen and in subsequent `e` exports) |
| `?` | Toggle keybinding help overlay (`?` or `Esc` closes) |
| `q` or `Ctrl+C` | Quit and restore terminal state cleanly (in `-attach` mode, `[q] detach` detaches without stopping the daemon) |
| `Q` (`Shift+Q`) | `-attach` mode only: stop the background client daemon after `y/N` confirmation |

### Server Interactive TUI Hotkeys (`-tui=auto|on` / `-attach`)

Running `rdp-broker-server` in an interactive terminal opens the server dashboard automatically (`-tui=auto`), while `systemd` (`INVOCATION_ID`), pipes, or `TERM=dumb` stay headless. Running `rdp-broker-server -attach` connects an **attach session** over the server's **admin API** without stopping it on detach:

| Key | Action |
|---|---|
| `c` | Copy the single-line `rdpbroker://` **connection link** to clipboard via OSC 52 (`go-osc52/v2`, works over SSH without `xclip`/`pbcopy`) |
| `v` | Toggle the masked-by-default **connection link** reveal drawer (`m` unmasks/masks, `c` copies via OSC 52, `h` sets public `host[:port]` inline) |
| `l` | Toggle log level (`info` 鈫?`debug`) |
| `u` | Check GitHub Releases for a newer version (`y/N` confirmation; prints `sudo systemctl restart rdp-broker-server` after update) |
| `/` | Filter live logs (`Enter` applies filter, `Esc` clears) |
| `p` | Pause / resume log scroll (`Up` / `Down` / `PgUp` / `PgDn` scroll while paused) |
| `x` | Toggle privacy redaction (masks listen/public host, **cert pin**, logs, and keeps the link drawer masked) |
| `?` | Toggle keybinding help overlay (`?` or `Esc` closes) |
| `q` or `Ctrl+C` | Stop foreground server cleanly, or detach without stopping the server in `-attach` mode |

## Run & Deploy

### Quick Install Scripts (`contrib/install/`)

Automated installers download the matching release binary from GitHub Releases, verify `SHA256SUMS.txt` + `-version`, and configure services cleanly across platforms:

- **Linux VPS server (`amd64` / `arm64`, sets up `xrdp` decoy parity by default on Debian/Ubuntu; pass `--no-decoy` to skip `xrdp`):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/main/contrib/install/install-server.sh | sudo sh -s -- --public-host <SERVER_IP>
  ```
- **macOS (`arm64` / `amd64`) & Linux (`amd64` / `arm64`) client:**
  ```bash
  # Interactive hidden prompt (or pass RDP_BROKER_LINK, --link-stdin, or existing --link-file <path>):
  curl -fsSL https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/main/contrib/install/install-client.sh -o install-client.sh
  sh install-client.sh --autostart --start

  # Or pipe/env without placing the PSK in CLI arguments or shell history:
  IFS= read -r RDP_BROKER_LINK; export RDP_BROKER_LINK
  curl -fsSL https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/main/contrib/install/install-client.sh | sh -s -- --autostart --start
  ```
- **Windows client (PowerShell 5.1+):**
  ```powershell
  irm https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/main/contrib/install/install-client.ps1 -OutFile install-client.ps1
  # Prompts with hidden input if neither $env:RDP_BROKER_LINK nor -LinkFile exists (or pass -LinkStdin):
  .\install-client.ps1 -Autostart -Start -AddToPath
  ```

After installation, run `rdp-broker-client -autostart=status|on|start|off|save-link` or press `b` inside the client TUI at any time to toggle start on boot.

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

Then connect from Windows, macOS, or Linux using `RDP_BROKER_LINK` or `-link-file` (avoid `-link`, which exposes the embedded PSK in `ps` process listings and shell history):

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

### 4. Background Client Daemon, Attach Sessions & OS Services (`-daemon`, `-attach`, `-stop`)

Run `rdp-broker-client -daemon` non-forking in the background with a loopback **admin API** (`127.0.0.1:0` unless `-admin` is set), a fresh 256-bit per-boot Bearer token, and a `0600` zero-secret **runtime state file** (`client-daemon.json` under `os.UserConfigDir()/rdp-broker/`, overridable with `-state-file`). Neither `PSK` nor **connection links** are ever written to the **runtime state file**:

```bash
# Start non-forking daemon (use RDP_BROKER_LINK or -link-file; avoid -link to prevent ps / shell-history PSK exposure)
export RDP_BROKER_LINK="rdpbroker://<psk>@203.0.113.10:3389?pin=<64-hex>"
./bin/rdp-broker-client -daemon -socks 127.0.0.1:1080

# Open a zero-flag attach session (q or Ctrl+C detaches; Q stops the daemon after y/N)
./bin/rdp-broker-client -attach

# Stop the running daemon cleanly (removes the runtime state file; exits non-zero if not running)
./bin/rdp-broker-client -stop
```

Ready-to-use OS service templates and setup instructions ship under [`contrib/services/`](contrib/services/README.md):
- **Linux (`systemd --user` client daemon):** [`contrib/services/rdp-broker-client.service`](contrib/services/rdp-broker-client.service)
- **Linux (`systemd` system server):** [`contrib/services/rdp-broker-server.service`](contrib/services/rdp-broker-server.service)
- **macOS (`launchd` user agent):** [`contrib/services/com.bubbleofmoon.rdp-broker-client.plist`](contrib/services/com.bubbleofmoon.rdp-broker-client.plist)
- **Windows (Task Scheduler & hidden launch):** [`contrib/services/rdp-broker-client-task.xml`](contrib/services/rdp-broker-client-task.xml)

### 5. Server TUI, Attach Mode & Loopback Admin API (`-tui`, `-attach`, `-admin`, `-pprof`)

Running `rdp-broker-server` in an interactive terminal launches its TUI automatically (`-tui=auto`), while `systemd` (`INVOCATION_ID`), pipes, or `TERM=dumb` stay headless. Pass `-admin 127.0.0.1:9090` (with optional `-public-host`) to write a `0600` server **runtime state file** and attach live over SSH without restarting the server:

```bash
# On VPS: bind admin strictly to loopback (add -pprof only when profiling)
./bin/rdp-broker-server-linux-amd64 \
  -listen :3389 \
  -public-host 203.0.113.10 \
  -fallback 127.0.0.1:33890 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -log-level info \
  -admin 127.0.0.1:9090

# Over SSH: open an attach session using the server runtime state file (q detaches)
ssh -t user@vps 'rdp-broker-server -attach'
```

Inside the server TUI (foreground or `-attach`), press `c` to copy the one-line `rdpbroker://` **connection link** via OSC 52, or `v` to open the masked-by-default reveal drawer (`m` unmasks/masks, `h` sets public `host[:port]`).

Inspect live server state or mint the link via HTTP over SSH (without leaking `PSK` or links into `/api/v1/status` or `/api/v1/logs`):

```bash
# Read the per-boot Bearer token from the 0600 server runtime state file on the VPS
# and pipe it via curl stdin (-K -) so secrets stay off both local and remote argv:
ssh user@vps '
  TOKEN="$(jq -r .token ~/.config/rdp-broker/server-daemon.json)"
  printf "header = \"Authorization: Bearer %s\"\n" "$TOKEN" | \
    curl -sS -K - http://127.0.0.1:9090/api/v1/status
'

# Token-gated link minting on the VPS (stdin config keeps Bearer token out of argv)
ssh user@vps '
  TOKEN="$(jq -r .token ~/.config/rdp-broker/server-daemon.json)"
  printf "header = \"Authorization: Bearer %s\"\n" "$TOKEN" | \
    curl -sS -K - -X POST -H "Content-Type: application/json" -d "{}" \
      http://127.0.0.1:9090/api/v1/link
'
```

- **Bearer auth & non-loopback safety:** **All** server Admin API routes (including loopback `GET /api/v1/status` and `/api/v1/logs`, `POST /api/v1/log-level`, `POST /api/v1/link`, and `/debug/pprof/*`) require the `Authorization: Bearer` token (`-admin` refuses non-loopback binds unless `-admin-token` is set, wraps non-loopback listeners in TLS, and loopback binds validate a loopback `Host` header).
- **`pprof` double-gating:** `/debug/pprof/` returns `404` unless **both** `-admin` and `-pprof` are enabled, always requires Bearer auth (even on loopback using the per-boot token), and disables `/debug/pprof/cmdline` (`404`).

### 6. Self-Updates & Version Metadata (`-version`, `-update`, `-no-update-check`, `u`)

Both binaries expose `-version` (printing version, commit, and build date; `dev` on un-injected local builds) and `-update` for verified upgrades from [GitHub Releases](https://github.com/bubbleofmoon/rdp-broker/releases):

```bash
./bin/rdp-broker-client -version
./bin/rdp-broker-client -update
./bin/rdp-broker-server -version
./bin/rdp-broker-server -update
```

- **Routing & opt-out:** Interactive TUIs run one non-blocking background check on startup (silent on error, skipped on `"dev"` builds and headless runs, disabled via `-no-update-check`; stable releases only). Inside the client TUI (`u`), when connected, checks and asset downloads route strictly through the active local SOCKS5 **tunnel** without falling back silently to the direct network (`AllowDirectFallback` is off by default); when disconnected or in standalone `-update` (unless `-socks <addr>` is passed), checks use the direct path (respecting standard proxy environment variables), and the server always connects directly (respecting standard proxy environment variables).
- **Verification & atomic swap:** Checks `api.github.com` with a 1-hour `ETag` cache (`os.UserCacheDir()/rdp-broker/update-check.json`) and falls back to `github.com/bubbleofmoon/rdp-broker/releases/latest` redirect on `403`/`429`. Enforces HTTPS-only GitHub hosts, serializes per-target updates via `<target>.update.lock`, verifies `SHA256SUMS.txt` and canonical `<tmp> -version` output, atomically replaces Unix binaries (`0755`), and on Windows moves the running `.exe` to a unique `<target>.<pid>.old` backup (attempting restore-on-failure and sweeping stale `.old` / `.*.old` files on next startup).
- **Conservative restart guidance:** The updater never silently kills an unmanaged daemon or runs `sudo`. After a successful in-TUI `u` update, foreground clients prompt you to quit and restart, client `-attach` sessions offer `[R]` to stop the daemon for supervisor restart, and the server prints `sudo systemctl restart rdp-broker-server`.

## Test

Run from repo root (`powershell.exe` on Windows):

```powershell
# Fast pre-commit checks (PS syntax, gofmt, glossary avoided-terms check, go vet, dead-export check, unit + fuzz seeds)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Fast

# Full suite (includes internal/e2e goroutine-leak, decoy parity, ACL, and admin tests)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1

# Full suite + cross-compiled Windows/Linux amd64 binaries + live CLI loopback smoke test (-version, -doctor, -daemon/-stop, -admin POST /api/v1/link)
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
go test -v ./internal/e2e     # full-stack SOCKS5, Win11 SChannel, decoy parity, leak, preflight, admin, daemon, updater
go test -race -count=1 ./...  # race detector (requires CGO / gcc)
```

- **`internal/adminapi`, `internal/cli`, `internal/obs`, `internal/proto`, `internal/updater`, `internal/version` & `cmd/{server,client}`:** Loopback `Host` + Bearer auth middleware, atomic `0600` zero-secret **runtime state file** lifecycle, Win11 25H2 `ClientHello` fixture diff (`JA3`/`JA4`), structural `X.224 CR`/`CC` parsing, full-`ClientHello`-bound **knock**, **cert pin** matching, single-line `rdpbroker://` URI parsing, 8-byte v4 **session grant**, `ResolvePSK`, log redaction, GitHub Releases `ETag`/redirect/checksum/swap tests, CLI flag/daemon/attach/stop/version validation, and wire `Fuzz*` targets.
- **`internal/tui`:** Deterministic Bubble Tea `Update`/`View` state-machine coverage for client and server dashboards (foreground and `-attach`), `c` OSC 52 copy, `v`/`m`/`h` link drawer, `u` update banner/confirmation, privacy redaction, and terminal resize.
- **`internal/transport`:** `smux` v2 sessions (`ServerSession` / `ClientSession`), `ErrTargetUnreachable` preservation, half-close propagation, and pooled bidirectional relay.
- **`internal/server` & `internal/e2e`:** Drives real `server.Server` 鈫?`client.Client` pairs over loopback TCP via SOCKS5 against an in-process HTTP origin and a strict `xrdp`-like **decoy**, plus lifecycle goroutine-leak checks, `replayGuard` failure-reason attribution, `-admin`/`POST /api/v1/link`/`-pprof` HTTP enforcement, client `-daemon` reconnect/attach/stop, SOCKS5-routed self-updates, `RunPreflight`, redacted **diagnostic bundle** export, and replay `Fuzz*` targets.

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
   - Authenticated connections transition directly from the **session grant** into `smux` v2 (`KeepAliveInterval = 10s`, `KeepAliveTimeout = 30s`, `MaxReceiveBuffer = 16 MiB`, `MaxStreamBuffer = 4 MiB`).
   - Each SOCKS5 `CONNECT` stream begins with `[1B StreamTypeProxy (0x01)][SOCKS5 rawAddr][1B padLen][32..223 random padding bytes]` to smear inner TLS record sizes, followed by a 1-byte server dial-status reply (`0x00` OK, `0x01` unreachable).

## License

MIT 鈥?see [LICENSE](LICENSE).
