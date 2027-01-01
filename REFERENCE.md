# rdp-broker reference

`rdp-broker` is a standalone TCP tunnel. A local SOCKS5 listener accepts application connections and sends them over a pinned TLS control channel to a server you manage. Its protocol is RDP-shaped. It does not start Microsoft's `mstsc.exe`, display a desktop, or control another computer.

```text
Application → local SOCKS5 port → rdp-broker client → rdp-broker server → destination
```

The default listener is `127.0.0.1:1080` and supports SOCKS5 CONNECT and, with a compatible server, UDP ASSOCIATE. It has no separate application password. Other users on a shared machine can also use the loopback port. Keep the binding local and choose a dedicated device for a system-wide background client. Server egress to private destinations is denied by default.

## OpenWrt router client

The [OpenWrt bundles](contrib/openwrt/README.md) include a router client and its LuCI page. Use the x86_64 IPK bundle for OpenWrt 24.10 or Kwrt 25.12-SNAPSHOT with opkg, and the APK bundle for OpenWrt 25.12 with apk. Select devices and routing policy in PassWall. Existing v0.6.4 servers still support TCP. Application UDP requires upgrading both the router and server.

## Dashboard

Run `rdp-broker` on either device. Press **,** for settings, **u** for a verified update and **?** for the current shortcuts. Configuration is separate from a running process. Opening or canceling settings leaves the active connection alone.

- **Create a link** on the host that should accept connections. Enter its public DNS name or IP address. Press Tab to edit the TCP port, which defaults to 3389. Allow that port in the host firewall. The foreground server stops when you quit. A systemd service stays running after logout.
- **Share a link** with **c**. This uses the terminal's OSC 52 clipboard support. If copying is unavailable, press **v** and then **m** to reveal the link in a private terminal. A connection link contains the PSK and the server certificate pin. Anyone who gets it can connect.
- **Import a link** on the other device. Paste it directly on the first screen or select the import action. Input is masked. Review the address and port. **Enter** connects once without saving. **y** saves the link and uses it on subsequent launches. Point an application at the displayed local address.
- **Edit a saved connection** from settings. Leave the link field blank to reuse the saved link, or paste a new one. Tab selects the port. Confirm changes only when ready for the connection to restart.
- **Detach** with **q** from an attached service. A foreground session stops with **q**. Use **Shift+Q** and confirm to stop an attached client. A running service and a successfully connected remote endpoint are separate states. Check the dashboard or press **d** for diagnostics.

### Online clients and traffic

Press **t** on the server or choose **Actions → Clients & traffic**. Use the arrows, **PgUp** / **PgDn** or the wheel to browse. **x** hides version labels on screen. **Esc** returns to the dashboard.

- **Clients** counts running client processes with at least one authenticated session on this server process. One client can hold eight sessions and still count once. Opening another dashboard attached to that client adds nothing. Two clients with the same link or address count separately. **Sessions 8/64** means eight live sessions out of a limit of 64. **Steady** means the recent session count stayed flat.
- **Known clients** means some sessions have no valid report. These appear as **unclassified** sessions and still contribute traffic. Update both ends to v0.7.4 or later for reporting. A dashboard attached to an older server shows **Clients unavailable**. During a Linux handoff the list covers the new server process. Older connections can still be draining.
- A client that verifies the server pin sends a random process value and short app and operating system versions when the server supports reporting. These labels are self-reported and carry no permissions. The dashboard assigns local row numbers. After the last session closes the server discards the row, versions and process value. A later connection starts fresh.
- **Upload** counts application bytes the server wrote to destinations. **Download** counts application bytes the server wrote back towards clients. Both include TCP and UDP and exclude transport framing, handshakes and management messages. The top totals cover the current period, including disconnected clients. Each row shows that client's continuous time online, even across a monthly reset.

Press **r** in this view, enter **1–31** or **0** for off, then press **Enter** to review. Choose **Apply** or press **y** to confirm. The default is day 1 at midnight in the server's local time. Short months use the last day. If the clock skips midnight, the first valid time of the day applies. Changing the schedule keeps current usage until the next reset. An offline server catches up at startup.

By default a private file next to the replay log holds only aggregate byte totals and the reset schedule. The server checks for changes every five seconds and saves on a clean shutdown. During a handoff, each reporting process merges its progress at these checkpoints. Abrupt power loss can lose uncommitted bytes. **NOT SAVED** indicates a storage failure. The server keeps tracking in memory and retries without replacing an invalid file. **Memory only** means the totals and schedule last until the server exits.

### Windows client lifecycle

Look for **FOREGROUND** or **ATTACH** before closing the terminal. **BOOT ON** only confirms that a startup entry is enabled. **LOGIN TASK** and **WINDOWS SERVICE** distinguish managed background clients.

Opening `rdp-broker` starts your existing enabled login task when it is stopped. The dashboard attaches after verifying the local client. If startup fails, the dashboard shows the error and leaves the port alone. The original task keeps its link path, port, pool limit and idle setting. If the local port is busy, first check for another foreground client. Export its diagnostics with **e** before closing it. The dashboard never terminates a process just because it owns that port.

For a v0.6.3 Windows client, rerun the [published PowerShell installer](README.md#install) for the first upgrade to v0.6.4. The old updater cannot apply the new restart logic to itself. A regular repair keeps identical images running. When replacing an active, matching login task it waits for a new authenticated local status response. A stopped registration stays stopped. The Windows service has a separate executable and can require administrator approval. A restart interrupts existing connections. If activation fails, check the reported service or task and reopen the dashboard. Avoid registering a second client on the same port.

### Diagnostic history

Use **Actions → Diagnostic history** or **h** on the client. History starts off. Press **t** and confirm to enable recording. Use **↑** and **↓** or the mouse wheel to browse, **r** to refresh, and **Esc** to return. **Shift+D** clears the history without changing the setting. Disabling recording also clears saved events. These actions require confirmation. The foreground and attached dashboards control the client they display. Upgrade an older daemon before using this feature.

The history keeps at most 128 events within 48 KiB. Records older than seven days are pruned when loaded or written. Writes are batched for up to a second and flushed on clean shutdown. Events include UTC times, run mode, operation categories and selected slow, retried or failed setup measurements. They exclude endpoints, link contents, secrets and free-form log messages. Personal clients use the owner-only `diagnostic-history.json` in the settings directory. The Windows service uses its own protected registry storage. Uninstallation removes the corresponding data.

**e** writes a separate diagnostic bundle to the current working directory. It includes the available history, recent in-memory logs and the live snapshot. Use **x** and check for **PRIVACY ON** before exporting a copy to share. Clearing history leaves manually exported files and live logs alone.

### Saved servers

Open `rdp-broker` and press **c** in the client dashboard, or choose **Saved servers** from Actions or Settings. The server dashboard still uses **c** to copy a link. The list is local to the unified terminal app.

| In Saved servers | Action |
| --- | --- |
| **a** | Paste a private link, optionally use **Tab** to enter a name, then review and confirm the save. This does not connect or enable startup. |
| **↑/↓**, mouse wheel, **Home** or **End** | Choose a server. The current selection is marked. |
| **Enter**, **→** or click a row | Review the target. Press **y** or choose **switch** to make it the default and reconnect. **Enter** alone cancels at the confirmation. |
| **r** | Rename the selection. Save an empty name to display its address. |
| **d** | Confirm deletion of a standby server. Switch away from the current server before deleting it. |
| **Esc** | Go back without applying the pending action. |

Only one server is active. Switching closes open connections and retains the local port, pool limit and stream idle timeout. A running Windows service or managed login client reloads the selection. A separately managed background process may need to be stopped by its owner first. There is no automatic failover or connection test when adding a link. You can switch again if a server is offline.

The existing `client.link` appears automatically. Choosing **save & reconnect** with another link keeps the old server in the list. A one-time import stays in memory. Label-only changes to the same link do not create duplicates. Up to 64 servers can be saved. Private links are stored in owner-only `servers.json` and the selected one remains in `client.link` for startup. Keep both files and their backups private. The dashboard’s privacy mode hides names and addresses in the list.

### Storage and removal

Personal settings are under `$XDG_CONFIG_HOME/rdp-broker` or `~/.config/rdp-broker` on Linux, `~/.config/rdp-broker` on macOS and `%APPDATA%\rdp-broker` on Windows. The settings file stores the selected mode, address, port and network options. The active link, saved server list and foreground server credentials are separate owner-only files. The server reuses its private key and certificate when reopening the same profile. Protect the configuration directory and its backups.

In settings press **Shift+D**, read the warning and press **y** to uninstall. The command-line equivalent is `rdp-broker uninstall`. It asks before removing app-owned startup entries, the program, saved personal settings, all saved servers, the default link and server keys. Links generated with removed keys will stop working. For unattended removal, pass `--yes`. The installer scripts' explicit uninstall switches also remove personal settings. The updater's `update-check.json` is removed from the operating system user cache. On Windows this may share a directory with the program. Unrelated cache files, custom links and separately installed xrdp packages stay in place.

### Upgrade from the split executables

**Upgrade clients first, then the server.** On each device still running v0.5.0 or earlier, run the [new installer](README.md#install) once. Those updaters look for the old role-specific asset names. Keep the pinned link and use `rdp-broker version` to check the installed build. Upgrade the local daemon as well as its dashboard before attaching. Local management requires mutual TLS.

In loopback preflight tests, a v0.5.0 client connecting to a v0.6.0 server failed with `invalid server key share` and the server logged `bad record MAC`. The reverse combination passed. These errors alone cannot identify a remote client's version. If an old client cannot connect, use the installer, then open **Actions → Run preflight checks** on the upgraded client.

If a previous client is still running, stop it with its original command first. Disable its old login registration before replacing it. Keep your saved link. For the old Linux system service, select **Migrate the existing service** and confirm the one-time restart. Use the manual guide for custom units. Later verified systemd updates hand over the listener without terminating established sessions.

## Layout

The unified entry point lives in `cmd/rdp-broker`. It delegates advanced flags to `internal/clientcmd` and `internal/servercmd`. `internal/profile` stores personal preferences, `internal/systemd` owns Linux service handoff and `internal/winservice` manages Windows service registration.

| Path | Purpose |
|---|---|
| `internal/adminapi/` | **Admin API** middleware (`Host` + constant-time Bearer auth, `middleware.go`), host server lifecycle (`host.go`), per-boot token generation, HTTP/NDJSON client (`client.go`, `sync.go`), JSON helpers (`http.go`), and OS-locked `0600` / NTFS owner-only private **runtime state file** leases (`state.go`) |
| `internal/autostart/` | Cross-platform OS **start-on-boot** / login service registration (macOS `launchd`, Linux `systemd --user`, Windows Task Scheduler) using `0600` / owner-only **link files** (`client.link`) (`autostart.go`, `launchd.go`, `systemd.go`, `schtasks.go`, `unsupported.go`) |
| `internal/cli/` | Unified `file > flag > env` secret/link/token loaders (`secret.go`, `psk.go`, `link.go`) and shared CLI runtime/signal/update helpers (`runtime.go`) |
| `internal/obs/` | `log/slog` structured logging (`obs.go`), bounded 1,000-entry ring buffer, dynamic level switching, non-blocking TUI log subscriptions, and secret/privacy redaction (`redact.go`) |
| `internal/proto/` | Win11 25H2 `X.224 CR`/`CC` templates & structural parsers (`rdp.go`), SChannel `uTLS` profile (`tls_profile.go`), **control channel** handshake (`control.go`), **cert pin** (`pin.go`), single-line `rdpbroker://` share link parser/formatter (`link.go`), 8-byte v4 **session grant** (`grant.go`), SOCKS5 framing (`socks5.go`), and wire `Fuzz*` targets (`fuzz_test.go`) |
| `internal/securefile/` | **Secure-file module** owning **private directory** validation/creation, exclusive OS file locks, durable replacement, and `0600` / protected owner-only NTFS DACL **owner-only file** persistence (`securefile.go`, `acl_*.go`, `lock.go`, `lock_*.go`, `replace_*.go`, `path_windows.go`) |
| `internal/transport/` | TCP `smux` v2 session management (`session.go`) and pooled bidirectional relay (`relay.go`) |
| `internal/server/` | TCP listener (`server.go`), `controlGate` pre-auth bounds/decoy `X.224` proxy & `selectedProtocol=0x0` diagnostic (`control_gate.go`), persistent `replayGuard` with typed failure attribution (`replay.go`), auto/shared TLS cert lifecycle (`cert.go`), default-deny private egress ACL (`egress.go`), `ServerStatusSnapshot` telemetry (`status.go`), loopback `-admin` + token-gated `POST /api/v1/link` + `-pprof` HTTP server (`admin.go`), and replay `Fuzz*` targets (`fuzz_test.go`) |
| `internal/client/` | Fail-closed **cert pin** check, TCP **control channel** RTT measurement, `DialContext`, live `Reconnect` (`client.go`), loopback `-daemon` **admin API** (`admin.go`), `ClientStatusSnapshot` telemetry (`telemetry.go`), isolated 5-stage **preflight check** (`preflight.go`), built-in latency & download/upload speed test (`speedtest.go`), redacted **diagnostic bundle** export (`diag.go`), and SOCKS5 listener |
| `internal/tui/` | Pure-Go Bubble Tea + Lip Gloss interactive client and server dashboards (`shell.go`, `model.go`, `view.go`, `server_model.go`, `server_view.go`, `remote_client.go`, `server_remote.go`, `update_state.go`, `sparkline.go`) with `-tui=auto|on|off` TTY/service detection and `-attach` mode |
| `internal/updater/` | GitHub Releases checker (`api.github.com` 1h `ETag` cache + `403`/`429` redirect fallback), SOCKS5-first/direct asset downloader, GitHub release attestation, SHA-256 and `-version` verification, and atomic binary swap (`updater.go`) |
| `internal/version/` | Build-time version metadata (`Version`, `Commit`, `BuildDate`) injected via `-ldflags` (`version.go`) |
| `internal/e2e/` | Loopback end-to-end suite (SOCKS5, Win11 SChannel, **decoy parity**, ACL, goroutine-leak teardown `leak_test.go`, `preflight_test.go`, `server_admin_test.go`, `client_daemon_test.go`, `updater_tui_test.go`, `telemetry_test.go`) |
| `contrib/install/` | Cross-platform installer scripts for Linux `systemd` servers (`install-server.sh`) and macOS/Linux/Windows clients (`install-client.sh`, `install-client.ps1`) |
| `contrib/services/` | Static OS service templates (`systemd --user`, Linux `systemd` server, macOS `launchd`, Windows Task Scheduler) and setup guide |
| `cmd/{server,client}` | CLI binaries (`rdp-broker server`, `rdp-broker client`) and flag/PSK/doctor/daemon/startup validation tests |

## Build

Use Go 1.27.5 as specified in `go.mod`. Build from the repository root.

```sh
go build -o bin/rdp-broker ./cmd/rdp-broker
```

On Windows, build the console application and the Task Scheduler launcher side by side. The launcher only starts the installed application with the daemon arguments and no console.

```powershell
go build -o bin\rdp-broker.exe .\cmd\rdp-broker
go build -ldflags "-H=windowsgui" -o bin\rdp-broker-background.exe .\cmd\rdp-broker-background
```

The [release workflow](.github/workflows/release.yml) builds native Linux and macOS programs for amd64 and arm64, and Windows amd64. The Windows installer also installs the GUI-subsystem launcher automatically. The source-only `cmd/client` and `cmd/server` entry points remain available to existing build scripts. Use the unified executable for installed updates.

## CLI Flags & Defaults

The client and server subcommands select the advanced flag parsers. Use `rdp-broker version` and `rdp-broker update` at the top level for a unified installation.

### Pre-Shared Key Precedence (`rdp-broker server` & `rdp-broker client`)

Both CLIs resolve the PSK in strict precedence order and fail closed if none is configured:
1. `-psk-file <path>` (reads file, trims trailing whitespace/newlines; fails startup if unreadable or empty)
2. Explicit `-psk <value>` flag (avoid on shared hosts where `/proc` or `ps` is visible)
3. `RDP_BROKER_PSK` environment variable (recommended when not using `-psk-file`)

### `rdp-broker server`

| Flag | Default | Description |
|---|---|---|
| `-listen` | `:3389` | TCP **control channel** listen address |
| `-public-host` | `""` | Optional public `host[:port]` advertised in `/api/v1/status`, TUI header, and `rdpbroker://` **connection links** (defaults to non-wildcard `-listen` host or a non-private local interface IP) |
| `-fallback` | `127.0.0.1:33890` | Real `xrdp`/RDP **decoy** endpoint. Pre-dialed per connection to proxy `X.224 CR → CC` verbatim and splice **probes**; fails closed if unreachable. Empty `""` synthesizes local `X.224 CC` (`flags=0x01`) and drops probes. |
| `-psk` | `""` | Pre-shared key (required unless `-psk-file` or `RDP_BROKER_PSK` is set; prefer `-psk-file` or `RDP_BROKER_PSK`) |
| `-psk-file` | `""` | Path to file containing pre-shared key (overrides `-psk` and `RDP_BROKER_PSK`) |
| `-cert`, `-key` | `""`, `""` | Optional TLS PEM paths. Point to `xrdp`'s cert/key PEM pair for shared-cert **decoy parity**. If both are omitted, auto-generates and persists `./rdp-broker-cert.pem` (`0644`) and `./rdp-broker-key.pem` (`0600` on Unix; protected owner-only NTFS DACL on Windows, re-restricted on startup if broader) across restarts. |
| `-replay-file` | `./rdp-broker-replay.log` | Persistent **knock** replay log path. Loads unexpired entries on startup (tolerating a truncated trailing line), compacts expired entries, and syncs accepted nonces to disk. Fails loudly at startup if unwritable; `""` disables disk persistence. |
| `-traffic-file` | `<replay-file>.traffic.json` | Private [traffic totals and monthly schedule](#online-clients-and-traffic). Pass `-traffic-file=` for memory only. An empty replay path also selects memory only unless a separate traffic path is set. |
| `-allow-private` | `false` | Allow proxy egress to loopback, RFC1918/RFC4193 private, link-local, CGNAT, multicast, and unspecified targets (dev/test only; default `false` enforces default-deny egress ACL) |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-bbr` | `false` | Request BBR for new authenticated Linux server connections. If unavailable, keep the system default and show a warning. |
| `-stream-idle` | `30m` | Close a stream after this much time without data in either direction. Set to `0` to disable on this end. |
| `-tui` | `auto` | Interactive Bubble Tea server TUI mode: `auto` (launches in interactive TTYs when not running under `systemd` `INVOCATION_ID` or `TERM=dumb`, staying headless in pipes/services), `on`, or `off` |
| `-attach` | `false` | Open a zero-flag **attach session** to a running server via its **runtime state file** (or explicit `-admin` + `-admin-token`); exiting detaches without stopping the server |
| `-admin` | `""` | Optional **admin API** listen address (e.g. `127.0.0.1:9090`). Serves secret-free `GET /api/v1/status` and `/api/v1/logs`, token-gated `POST /api/v1/log-level` and `POST /api/v1/link`, requires Bearer auth across **all** routes (including loopback `GET`), and writes a `0600` **runtime state file** with an auto-generated per-boot Bearer token unless `-admin-token` is set. Refuses non-loopback binds without `-admin-token`, and uses HTTPS on every server admin listener, including loopback. |
| `-admin-token` | `""` | Optional `Authorization: Bearer <token>` secret for `-admin` / `-attach` (prefer `-admin-token-file` or `RDP_BROKER_ADMIN_TOKEN`; auto-generated per boot when unset on loopback) |
| `-admin-token-file` | `""` | Path to file containing Bearer token for `-admin` / `-attach` (overrides `-admin-token` and `RDP_BROKER_ADMIN_TOKEN`) |
| `-admin-cert-pin` | `""` | Optional SHA-256 leaf **cert pin** (`sha256:<hex>`) for remote `-attach` over HTTPS without a local **runtime state file** |
| `-state-file` | `""` | Override server **runtime state file** path (defaults to `os.UserConfigDir()/rdp-broker/server-daemon.json` when `-admin` is set; required for loopback administration) |
| `-pprof` | `false` | Mount `net/http/pprof` handlers under `/debug/pprof/` on `-admin` (requires `-admin` and Bearer token; `/debug/pprof/` returns `404` when `false`; `/debug/pprof/cmdline` always returns `404`) |
| `-print-link` | `""` | Print a single-line `rdpbroker://<psk>@<host>:<port>?pin=<hex>` share link for `<host[:port]>` (inheriting `-listen` port if omitted) to stdout and exit `0` |
| `-version` | `false` | Print build version, commit, and build date, and exit `0` |
| `-update` | `false` | Check GitHub Releases, verify provenance, SHA-256 and the staged version, swap the binary, and exit |
| `-no-update-check` | `false` | Disable the automatic non-blocking GitHub release check on interactive TUI startup |

On startup, `rdp-broker server` logs its leaf **cert pin** as `cert_pin=sha256:<64-lowercase-hex>`. Its TLS config sets `SessionTicketsDisabled: true` so authenticated TLS 1.3 flights emit zero post-handshake `NewSessionTicket` records. When `-admin` is enabled and another live server owns the **runtime state file**, running `rdp-broker server` prints a hint to run `rdp-broker server -attach`.

### `rdp-broker client`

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
| `-pool` | `8` | Maximum number of TCP sessions, from 1 through 16. Also accepted with `-autostart=on` and `-autostart=start`. |
| `-stream-idle` | `30m` | Inactivity timeout for each application stream. Examples include `2h` and `0` (off). |
| `-tui` | `auto` | Interactive Bubble Tea CLI TUI mode: `auto` (enables the full-screen dashboard when both stdout and stderr are interactive TTYs, falling back automatically to plain structured logs when piped, redirected, or scripted), `on`, or `off` |
| `-log-level` | `info` | Structured `log/slog` verbosity (`info` or `debug`) mirrored into the 1,000-entry in-memory log ring buffer |
| `-doctor` | `false` | Run an isolated, strictly user-triggered 5-stage **preflight check** (`TCP Dial → X.224 CR/CC → uTLS + Cert Pin → Knock + Session Grant`, plus opt-in Stage 5) and exit (`0` on pass, `1` on any stage failure) |
| `-doctor-target` | `""` | Optional `host:port` target for Stage 5 (`SOCKS5 Target Dial`) during `-doctor` (requires `-doctor`; omitted by default so no third-party traffic or egress ACL hits occur) |
| `-speedtest` | `false` | Run a manual latency, download and upload test. Exit 0 on success or 1 on failure. |
| `-speedtest-multi-upload` | `false` | Add a comparison of four independent uploads to `-speedtest`. Adds 5 MB total. Cannot be combined with `-speedtest-no-upload`. |
| `-speedtest-bytes` | `6000000` | Total bytes in each download phase. The parallel phase divides this budget across four requests. |
| `-speedtest-dl-url` | `https://speed.cloudflare.com/__down?bytes={bytes}` | Download URL template for `-speedtest` (`{bytes}` placeholder) |
| `-speedtest-ul-url` | `https://speed.cloudflare.com/__up` | Upload POST URL for `-speedtest` |
| `-speedtest-latency-url` | `https://cp.cloudflare.com/generate_204` | Latency probe URL for `-speedtest` |
| `-speedtest-no-upload` | `false` | Skip the upload phase during `-speedtest` |
| `-diag-out` | `""` | Optional file path to export a redacted **diagnostic bundle** JSON (`0600`, stripping `PSK` and connection links) on startup failure or clean exit |
| `-daemon` | `false` | Run non-forking and headlessly with a loopback **admin API** (`127.0.0.1:0` unless `-admin` is set), per-boot Bearer token, and `0600` **runtime state file** (`contrib/services/` has OS templates) |
| `-attach` | `false` | Open a zero-flag **attach session** to a running `-daemon` via its **runtime state file** (or explicit `-admin` + `-admin-token`). Multiple concurrent **attach sessions** are supported. |
| `-stop` | `false` | Discover a running `-daemon` via its **runtime state file** (or explicit `-admin` + `-admin-token`), call `POST /api/v1/shutdown`, wait for clean exit and state file removal, and exit (`1` if no daemon is running) |
| `-admin` | `""` | Loopback-only mutual TLS **admin API** listen address (defaults to `127.0.0.1:0` when `-daemon` is set; non-loopback binds are rejected) |
| `-admin-token` | `""` | Optional Bearer token for `-admin` / `-attach` / `-stop` (prefer `-admin-token-file` or `RDP_BROKER_ADMIN_TOKEN`; auto-generated per boot when unset on loopback) |
| `-admin-token-file` | `""` | Path to file containing Bearer token for `-admin` / `-attach` / `-stop` |
| `-state-file` | `""` | Override **runtime state file** path (defaults to `os.UserConfigDir()/rdp-broker/client-daemon.json` when `-daemon`, `-stop`, or `-attach` is used; required for local management). Never stores `PSK` or **connection links**. |
| `-autostart` | `""` | Manage OS start-on-boot client registration (`on`, `off`, `status`, `start`, or `save-link`) using macOS `launchd`, Linux `systemd --user`, or Windows Task Scheduler (reads/writes `client.link` with `0600` / owner-only ACL; rejects `-insecure`). |
| `-version` | `false` | Print build version, commit, and build date, and exit `0` |
| `-update` | `false` | Use the running client or saved link for a verified update. An explicit `-socks` selects a loopback listener. See [release checks](#6-release-checks). |
| `-no-update-check` | `false` | Disable the automatic non-blocking GitHub release check on interactive TUI startup |

**Fail-closed validation:** `rdp-broker client` refuses to start or dial if both `-pin` (or `-link`) is empty and `-insecure` is `false`, rejects mixing a link with `-server`/`-pin`/`-sni`/`-psk`/`-psk-file`/`-insecure`, rejects combining `-doctor`, `-speedtest`, `-daemon`, `-attach`, `-stop`, or `-update` with incompatible modes, rejects invalid `-tui` or `-log-level` values, and rejects `-doctor-target` / `-speedtest-*` when their parent mode flag is not set. `rdp-broker server` rejects `-pprof` when `-admin` is empty, rejects non-loopback `-admin` addresses when `-admin-token` is empty, and rejects mixing `-attach` or `-update` with server startup flags.

### Navigating the dashboards

Press any arrow key or click **Actions** to open a vertical menu. Type a keyword, select with ↑ or ↓ and use → or **Enter** to open. Use ← or **Esc** to return. The shortcuts alongside each action work directly when the menu is closed.

Press **i** or click **details** on either dashboard to inspect the connection. Press **?** for the full list of shortcuts. In either view, use **Tab** or **PgDn** for the next page, **Shift+Tab** or **PgUp** for the previous one, or scroll over the text. **Esc** returns to the dashboard with your log filter and pause state intact.

Click a field or use ↑, ↓ or **Tab** to move between fields. Use ← and → to edit text or change a setting. Confirmations start on the safe choice. Select the other button before pressing **Enter**, click it, or press **y**. Pasting cannot confirm an action. On first import, **Enter** at the review screen connects once without saving.

In terminals with mouse reporting, scroll up over logs to pause and scroll back down to follow the newest entries. A manual pause with **p** stays paused until you press **p** again. While paused, ↑ and ↓ scroll the log. Use ← or → for Actions.

### Client Interactive TUI Hotkeys (`-tui=auto|on` / `-attach`)

The client dashboard shows connection status, upload and download totals, combined transfer rate, pool use, errors and logs. If an attached daemon goes away, the dashboard labels the last snapshot and tries to reattach. The TCP time in **Details** comes from connection setup. It can stay unchanged for the life of a session.

| Key | Action |
|---|---|
| `i` | Show the server and local addresses, certificate pins, TCP handshake estimate, throughput history and active and recent streams. |
| `c` | Open saved servers when available in the unified client. |
| `r` | Force a clean tunnel reconnect |
| `l` | Toggle log level (`info` → `debug`) |
| `d` | Run the isolated 5-stage **preflight check** and open the results drawer (`Esc` closes drawer) |
| `s` | Run the normal four-phase speed test. Esc cancels or closes the results. |
| `Shift+S` | Run **Compare uploads**. Adds a fifth phase with the same upload budget split four ways. |
| `h` | View or manage [diagnostic history](#diagnostic-history) |
| `e` | Export a redacted **diagnostic bundle** JSON to `./rdp-broker-diag-<UTC>.json` (`0600`, respecting privacy mode) |
| `b` | Toggle start on boot (registers/removes macOS `launchd`, Linux `systemd --user`, or Windows Task Scheduler login service; prompts `y/N` to save `0600` `client.link` if needed) |
| `u` | If the Windows service is behind, confirm a local sync first. Otherwise check for a verified update over the active client connection. Reopen a foreground client to use the new version. |
| `/` | Filter live logs (`Enter` applies filter, `Esc` clears) |
| `p` | Pause / resume log scroll (`Up` / `Down` / `PgUp` / `PgDn` scroll while paused) |
| `x` | Toggle privacy screenshot redaction (masks server host, **cert pin**, and stream target hosts on screen and in subsequent `e` exports) |
| `?` | Toggle keybinding help overlay (`?` or `Esc` closes) |
| `q` or `Ctrl+C` | Quit and restore terminal state cleanly (in `-attach` mode, `[q] detach` detaches without stopping the daemon) |
| `Q` (`Shift+Q`) | `-attach` mode only: stop the background client daemon after `y/N` confirmation |

### Server Interactive TUI Hotkeys (`-tui=auto|on` / `-attach`)

Running `rdp-broker server` in an interactive terminal opens the server dashboard automatically (`-tui=auto`), while `systemd` (`INVOCATION_ID`), pipes, or `TERM=dumb` stay headless. Running `rdp-broker server -attach` connects an **attach session** over the server's **admin API** without stopping it on detach:

| Key | Action |
|---|---|
| `i` | Show listener and certificate information, connection limits, counters and alerts. |
| `t` | Show [online clients and traffic](#online-clients-and-traffic). Use `r` here to edit the reset day and `Esc` to go back. |
| `g` | Expand or group repeated non-tunnel and malformed input from the same source within a UTC minute. Filtering or pausing shows individual events. The raw journal and authentication warnings remain intact. |
| `c` | Copy the single-line `rdpbroker://` **connection link** to clipboard via OSC 52 (`go-osc52/v2`, works over SSH without `xclip`/`pbcopy`) |
| `v` | Toggle the masked-by-default **connection link** reveal drawer (`m` unmasks/masks, `c` copies via OSC 52, `h` sets public `host[:port]` inline) |
| `l` | Toggle log level (`info` → `debug`) |
| `u` | Check GitHub Releases for a newer version (`y/N` confirmation; hands off the installed Linux service after verification) |
| `/` | Filter live logs (`Enter` applies filter, `Esc` clears) |
| `p` | Pause / resume log scroll (`Up` / `Down` / `PgUp` / `PgDn` scroll while paused) |
| `x` | Toggle privacy redaction (masks listen/public host, **cert pin**, logs, and keeps the link drawer masked) |
| `?` | Toggle keybinding help overlay (`?` or `Esc` closes) |
| `q` or `Ctrl+C` | Stop foreground server cleanly, or detach without stopping the server in `-attach` mode |

## Run & Deploy

### Verified installation

The [README commands](README.md#install) install **v0.7.5** using verified installers from a specific source commit. Copy the entire line from the official README. That line contains the SHA-256 of the script. The shell first downloads the full script, then checks the content it will run. A mismatch stops installation. The files already published with [v0.7.4](https://github.com/bubbleofmoon/rdp-broker/releases/tag/v0.7.4) retain their original signatures and timeouts.

| Stage | Direct GitHub | GH-Proxy | Total budget per file |
|---|---|---|---|
| README script | 5 s total | 12 s total | One attempt per route |
| Checksums and signature | 5 s idle | 12 s idle | 20 s each |
| Application, launcher or Linux verification tool | 5 s idle | 12 s idle | 120 s each |

The first command uses curl's download meter. The installer shows the source, file, received bytes, average speed and elapsed time. When the server supplies a length, it also shows the percentage. A long transfer can continue while bytes arrive. Subsequent stages report checksum verification, unpacking, release verification, version checks and installation.

**Automatic mode** starts on GitHub. The README command and installer can retry a stalled or interrupted transfer or an HTTP 408, 429 or 5xx response on [GH-Proxy](https://gh-proxy.com/). A successful switch carries over to the rest of the installation. The retry shares the file's remaining budget. Signature, size and hash errors stop installation. The installer never forwards a temporary redirect query, connection link or GitHub credential to the mirror. GH-Proxy sees the public file paths and your download IP address.

**[Mirror only](README.md#mirror-only)** is available separately for both platforms. It skips the GitHub attempt even for the script. For a trusted local copy of the new installers, use `-MirrorOnly` in PowerShell or `--mirror-only` in either shell installer. This mode requires the official repository. It stops if the mirror fails.

**GitHub only** is available by setting `$env:RDP_BROKER_NO_MIRROR = '1'` in PowerShell or `export RDP_BROKER_NO_MIRROR=1` in a shell before using the automatic command. This setting conflicts with mirror-only mode. Installation does not change the dashboard update route or timers.

The README uses `-Bootstrap` or `--bootstrap` with the pinned source installer. Release installers use their own embedded pins. Both prefer a compressed program when available and verify the archive and unpacked executable. The program must match the signed manifest, repository, tag and expected version. Windows checks the extracted background launcher separately. To verify a published installer independently, use that release's own manifest, signature and files together.

**Windows direct launch.** The official EXE can install offline for the current user. **Install and open** adds the command to the user PATH once. **Run once** skips installation. Opening the program alone does not opt you into background startup. Saving a new connection offers the normal Windows service setup. The same or an older downloaded version opens the installed dashboard. A newer download offers an update. Repeated interactive launches in the same Windows session leave the first dashboard running.

**Different Windows versions.** The dashboard title identifies the running client. `rdp-broker version` identifies the command you launched. In a newer dashboard attached to an older Windows service, press **u** and confirm the short reconnect. `rdp-broker update` offers the same local repair. It rechecks both versions before requesting approval, leaves settings unchanged and checks the replacement's actual version. Press **u** again to check for a newer release. If you are still using v0.7.2 or earlier, run the current installer once.

**Paired Windows updates (after v0.7.5).** In an installed copy, **u** and `rdp-broker update` check the application and its bundled `rdp-broker-background.exe` against the same signed release. A missing or outdated launcher can be repaired on its own without restarting a current client. A version upgrade also refreshes your existing Windows service or reconnects an active login task. A stopped service stays stopped. If administrator approval is declined, reopen the installed app and press **u** to retry service sync. Updates never register a new service or task. On v0.7.5 and earlier, rerun the Windows installer to repair a stale launcher.

**TCP connection timeouts.** When the connection to the selected server times out and the pool is empty, the client retries even if no application is using it. The dashboard shows **TCP TIMEOUT** and a countdown. After each failed TCP dial the delay grows from 1 to 2, 4, 8, 16 and then 30 seconds, with a 30-second cap. A successful connection resets the delay. Press **r** to reconnect immediately. Application requests share the next attempt within their own existing deadlines. Certificate, authentication, protocol and destination errors do not start this timer.

On Windows, Linux and macOS the client groups local address and route notifications for 200 ms. With no healthy session it can then retry a failed server dial or replace a pending TCP dial immediately. If changes continue, it checks again after 500 ms of quiet. Healthy sessions keep running. If all the old sessions drop within the next minute, the client reconnects without waiting for application traffic. Timed retries still work when the OS cannot provide notifications. This feature does not change DNS settings, interfaces or routes.

**Server name lookup failures.** If Windows starts before DNS is ready, the dashboard shows **SERVER DNS**. While no session is available the client schedules up to five retries after 1, 2, 4, 8 and 15 seconds, using the configured server name and system resolver. Press **r** to retry now or **d** to check the connection. Repeated DNS errors need a working system resolver and a correct saved name. Reinstalling cannot repair a missing DNS record.

**Windows from v0.6.3.** The published `install.ps1` contains the SHA-256 of the application built for that release. PowerShell checks the file with `Get-FileHash` before running it in verification mode. The application checks the Sigstore bundle offline against its embedded public trust roots, the GitHub Actions issuer, the repository, the release workflow, the exact tag and a GitHub-hosted runner. The installer then checks the application and background launcher against the signed manifest and probes both versions. A saved script targeting a different release downloads its own pinned application for verification first. The source template supports offline installation and removal.

For subsequent updates, the installed application verifies the new manifest **before downloading the candidate**. Neither path needs GitHub CLI. If an older Windows dashboard reports a missing `gh.exe`, close it and rerun the [PowerShell install command](README.md#install) once. The installer keeps saved settings. A running client may disconnect, so reopen `rdp-broker` afterwards. The same recovery applies if a trust root changes before an older verifier has been updated. See the [trust root guide](internal/releaseverify/README.md).

**Mac terminal from v0.7.2.** Use the [one-line installer](README.md#install) on Intel and Apple silicon Macs. If a previous installer failed on a group-writable Homebrew Cellar, rerun the current command once. Leave the directory permissions intact. After installation, open a new terminal and enter `rdp-broker`. Use **b** to opt into login startup and **q** to detach from a running background client. Uninstall with `rdp-broker uninstall`.

The published `install.sh` selects the appropriate Mac program, including when Terminal is translated by Rosetta. The release workflow embeds both SHA-256 values before attesting the installer and checks an actual install before publication. The trusted script checks the matching digest before running any downloaded program. The pinned program verifies the tagged manifest. The script checks the file hash and version. A saved script defaults to its own tag. When requesting another tag explicitly, the installer verifies its manifest using the pinned program first. The unified Mac dashboard uses the same offline verifier for updates. The source script accepts a trusted local file via `--binary`. Online Mac setup from source requires the explicit README bootstrap or mirror-only option.

**Linux.** Linux can bootstrap a private GitHub CLI verifier using a pinned archive digest. Both new Linux installers supply the same public trust material as the native verifiers, so release verification can run offline even with an empty cache.

For offline verification, use a trusted GitHub CLI on a connected machine to fetch the Sigstore trust roots independently of the release. Transfer them and the release files to the offline machine. Run the following in a POSIX shell, substituting the selected tag and installer as needed.

```sh
# On the connected machine
gh attestation trusted-root > trusted_root.jsonl

# On the offline machine
tag=v0.6.0
for file in install.sh SHA256SUMS.txt rdp-broker-linux-amd64; do
  gh attestation verify "$file" --bundle SHA256SUMS.txt.sigstore.json \
    --custom-trusted-root trusted_root.jsonl --repo bubbleofmoon/rdp-broker \
    --signer-workflow bubbleofmoon/rdp-broker/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners || exit 1
done
grep '  rdp-broker-linux-amd64$' SHA256SUMS.txt | sha256sum -c -
chmod 0755 rdp-broker-linux-amd64
sh install.sh --binary "$PWD/rdp-broker-linux-amd64"
```

For Windows, verify `install.ps1`, `rdp-broker-windows-amd64.exe`, `rdp-broker-background-windows-amd64.exe` and the manifest using the same options. Check both digests with `Get-FileHash -Algorithm SHA256`. Put the verified executables in a protected directory as `rdp-broker.exe` and `rdp-broker-background.exe`. Run `.\install.ps1 -Binary .\rdp-broker.exe`. The local-file options deliberately rely on the operator's independent verification.

The standalone installer sources remain in [contrib/install](contrib/install/). The general installers are published as `install.sh` and `install.ps1`. Use `install-server.sh` for the advanced systemd and xrdp configuration below. The TUI's new service setup leaves existing xrdp settings alone.

### 1. Linux `xrdp` Decoy Setup (Ubuntu/Debian, `0x1301` Parity)

Configure `xrdp` on `127.0.0.1:33890` (`port=tcp://127.0.0.1:33890` and `security_layer=tls` in `/etc/xrdp/xrdp.ini`) so `rdp-broker server` and `xrdp` share `/etc/xrdp/cert.pem` and `/etc/xrdp/key.pem` and select the same TLS 1.3 cipher suite (`0x1301` / `TLS_AES_128_GCM_SHA256`, `JA4S = t130200_1301_a56c5b993250`):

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

> **Troubleshooting `selectedProtocol=0x0`:** If `rdp-broker server` logs `[server] WARNING: decoy returned non-TLS X.224 CC selectedProtocol=0x0 (PROTOCOL_RDP)`, `xrdp` declined TLS during `X.224`. Check `id xrdp` includes `ssl-cert`, `/etc/xrdp/key.pem` is group-readable by `ssl-cert` (`0640 root:ssl-cert`), and `/etc/xrdp/xrdp.ini` does not force `security_layer=rdp`.

### 2. VPS Server (shared-cert `xrdp` decoy parity, `3389/tcp`, persisted replay log)

For this deployment, open TCP `3389` in the VPS firewall and run `rdp-broker server` with read access to `/etc/xrdp/cert.pem` and `/etc/xrdp/key.pem`.

```bash
# Store secret outside process args (chmod 0600 /etc/rdp-broker/psk)
umask 077
printf '%s\n' "replace-with-a-strong-random-psk" > /etc/rdp-broker/psk

# Start on 3389/tcp sharing xrdp's TLS cert/key
rdp-broker server \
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
rdp-broker server \
  -listen :3389 \
  -cert /etc/xrdp/cert.pem \
  -key /etc/xrdp/key.pem \
  -psk-file /etc/rdp-broker/psk \
  -print-link 203.0.113.10
```

Then connect from Windows, macOS, or Linux using `RDP_BROKER_LINK` or `-link-file` (avoid `-link`, which exposes the embedded PSK in `ps` process listings and shell history):

```bash
export RDP_BROKER_LINK="rdpbroker://<psk>@203.0.113.10:3389?pin=<64-hex>"
rdp-broker client -socks 127.0.0.1:1080

# Built-in 5-stage preflight check and 4-phase speed & latency test (reports MB/s + Mbps)
rdp-broker client -doctor
rdp-broker client -speedtest

curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

Or connect with explicit `-server`, `-pin`, and `RDP_BROKER_PSK`:

```bash
export RDP_BROKER_PSK="replace-with-a-strong-random-psk"
export PIN="sha256:<64-hex-from-server-log>"

rdp-broker client \
  -server 203.0.113.10:3389 \
  -socks 127.0.0.1:1080 \
  -pin "$PIN"
```

- **Domain / SNI deployment:** add `-sni rdp.example.com` (or `&sni=rdp.example.com` in the link) when connecting through a hostname; omit SNI for direct-IP connections.
- **Zero-downtime cert rotation:** pass comma-separated pins (`-pin "sha256:<old>,sha256:<new>"` or `?pin=<old>,<new>`) on clients before swapping the shared `-cert`/`-key` PEM pair on `xrdp` and `rdp-broker server`.
- **Layered preflight check, speedtest & diagnostic bundle:** run isolated checks without starting a SOCKS5 listener:
  ```bash
  # Stages 1-4 only (TCP -> X.224 -> uTLS+pin -> knock+grant)
  rdp-broker client -doctor -server 203.0.113.10:3389 -pin "$PIN"

  # Opt-in Stage 5 (also verifies end-to-end SOCKS5 proxy stream dial to target)
  rdp-broker client -doctor -doctor-target example.com:443 -server 203.0.113.10:3389 -pin "$PIN"

  # Export redacted diagnostic bundle JSON (0600, PSK and link stripped) on exit/failure
  rdp-broker client -tui=off -diag-out ./rdp-broker-diag.json
  ```
- **Local smoke testing:** pass `-allow-private` on the local test server and `-insecure` only in dev/test.

### Connection performance

In **Settings → Edit connection**, set **Pool limit** to 1–16. The client starts with one TCP session and opens more as streams overlap, up to eight by default. The dashboard shows healthy sessions and the limit, including connections on standby. New streams favor empty or less busy sessions. A single established transfer stays on one session. Extra sessions with no streams for five continuous minutes close automatically, leaving one healthy connection. A server accepting 64 sessions can accommodate eight fully expanded default clients or four at the maximum.

Stream rows pair the local stream number with the underlying session ID (`s=`, hexadecimal). An optional `×2/queue` means two attempts with a pre-submission queue retry. The `setup` field in status and diagnostic JSON contains the current or last session ID, the previous session on retry, attempt count, final stage and cumulative times in nanoseconds for pool acquisition, opening the stream, sending the request and waiting for the server response. The response interval includes both transit and server work. All attempts share a 15-second deadline or a shorter caller limit. A queued open can switch before submitting its destination. A lost session during establishment can be retried within the same budget. Target refusals, completed streams and expired operations are never replayed.

**Idle timeout** closes an application stream after 30 minutes without data in either direction. For intentionally silent SSH sessions, raise the timeout or select **Off** on both ends. The shorter enabled timeout wins. Session keepalives do not reset it. Once one side finishes writing, the other may keep sending. A separate two-minute stall guard resets with reverse traffic, even when the ordinary idle timeout is disabled.

On a Linux server, open **Actions**, type **BBR** and choose **Settings → Edit the systemd service**. Use ← or → on **TCP control (BBR)** to switch between **System** and **BBR**. Leave **Public host** empty to keep an existing host or automatic detection. Review the port and press **y** to apply. This restarts the managed server and disconnects current sessions. Creating a new link still needs a host. For a foreground server choose **Create a link in this terminal**.

The Linux installer accepts `--bbr`, `--no-bbr` and `--stream-idle 30m`. BBR applies to new authenticated connections. If the kernel or account cannot use BBR, the dashboard warns and keeps the system default. The program leaves kernel modules, privileges, queueing and host TCP policy unchanged. See [Linux TCP socket options](https://man7.org/linux/man-pages/man7/tcp.7.html).

**System default** leaves socket policy to the host. **Requested** means the dashboard has no verified live BBR sessions yet, including on older servers. **Active** counts open sessions where the kernel confirmed BBR. **Unavailable** explains the fallback. If the module is missing, ask the host administrator about `tcp_bbr`. If access is denied, check the service account's permitted algorithms. A settings check runs as the dashboard user. The server checks again at startup under its own identity. Existing sessions keep their previous algorithm.

Press **s** for normal testing. Press **Shift+S** or select **Actions → Compare uploads** to opt in to a parallel upload. Older background clients must be upgraded first. No extra upload runs automatically.

| Manual test | Download payload | Upload payload | Total payload |
| --- | ---: | ---: | ---: |
| **s** | 6 MB once and 6 MB across four requests | 5 MB once | 17 MB |
| **Shift+S** | Same | 5 MB once and 5 MB across four requests | 22 MB |

The 60-second budget covers the whole run. Figures exclude headers, latency probes and transport overhead. The command-line equivalent uses `-speedtest -speedtest-multi-upload` with your normal client settings. Download URL templates should include `{bytes}`. Each transfer reports distinct HTTP connections and TCP sessions. An upload needs a complete request write and a successful HTTP response. When a transfer fails, its byte count shows local progress and the result has no success rate. The count alone cannot confirm how many bytes the destination stored.

Compare repeated runs on the same route. An improvement with four independent requests does not predict faster transfers on a single established connection.

### 4. Background operation and updates

See the [service guide](contrib/services/README.md) for systemd, Windows services, Task Scheduler and macOS. The normal command for an installed service is `rdp-broker`. It opens an attach session without starting a duplicate listener.

A verified systemd update swaps the program under the installation and update locks. The old process stops accepting, finishes pending handshakes and releases the replay log and runtime state. Its successor receives the open TCP listener. After readiness, systemd tracks the successor as the main process. Existing sessions can continue on the previous version until they disconnect, including new streams inside an existing control channel. The dashboard shows the new process's counters. Use a full restart during a maintenance window if every session must immediately use a new version. A failed activation restores the previous binary and the original server resumes listening. Editing the port or host is a separate restart.

On Windows, saving a connection offers a machine-wide Windows service under LocalService. The first installation requests UAC approval. Declining the prompt selects a login task for the current SID. The task remains visible in Task Scheduler. Its launcher creates the client with no console. A Windows service update warns before briefly interrupting connections. Stop the background client with `rdp-broker -stop`.

### 5. Local administration

The authenticated server `GET /api/v1/status` includes `session_limit` and a `traffic` snapshot with anonymous live rows, unclassified session count, current period totals and the next reset. Use `?privacy=true` to omit version labels. Authenticated `POST /api/v1/traffic` accepts `{"reset_day":31}` with any integer from 0 (off) through 31. It updates the schedule without disconnecting clients.

The client daemon and loopback server admin listeners use TLS 1.3 with a pinned server certificate and a per-boot client certificate. The admin API also checks the loopback Host header and bearer token. Store access to the management identity is limited by the owner-only state file or the protected Windows service record. An identity from another installation or previous boot does not authenticate. Neither the tunnel PSK nor a connection link is stored in the runtime record. Treat the **whole** record as confidential.

The Linux service uses `/var/lib/rdp-broker/server-daemon.json` under its own account. The installed launcher runs the attach session with that account's privileges. It can apply a confirmed stable update without giving the server write access to its own executable.

Standalone foreground management uses the per-user state path. The advanced client commands are `rdp-broker client -daemon -link-file PATH`, `rdp-broker client -attach` and `rdp-broker client -stop`. The equivalent server commands are `rdp-broker server -admin 127.0.0.1:0 -psk-file PATH` and `rdp-broker server -attach`. Use the same `-state-file PATH` when overriding discovery. Local mutual TLS requires a state destination. Remote server administration is a separate opt-in HTTPS listener that requires an explicit bearer token and trusted certificate.

### 6. Release checks

The client dashboard waits for a connection before its automatic check. Development and headless builds skip automatic checks, as does `-no-update-check`. Press **u** or run `rdp-broker update` for a manual update. The updater uses the running client for GitHub requests, downloads and [release verification](#verified-installation). If only a saved pinned link is available, a manual update opens a temporary local connection and closes it afterward.

If the selected client connection fails, reconnect and press **u** to retry. There is no automatic switch to a direct connection. A server-only or unconfigured installation uses the system network. To recover when the saved link can no longer connect, fix the link in Settings or explicitly run the [installer](README.md#install).

## Test

Linux CI and release builds run the following checks from the repository root. The dependency check uses Go and `jq` to compare all declared module versions, the standard library and the toolchain with published Go advisories. A match calls for dependency review and does not establish whether application code reaches the affected functionality.

```sh
sh scripts/check_dependencies.sh
sh scripts/test_server_credentials.sh contrib/install/install-server.sh
sh scripts/test_release_verification.sh
sh scripts/test_unified.sh
# With a running systemd user manager
sh scripts/test_systemd_handoff.sh
```

An active advisory or an unavailable database blocks release. Update the dependency and rerun the checks. There are no standing exceptions. Any exception requires a reviewed change recording the advisory, versions, owner, reason and expiration date, plus an automated test that enforces the expiration.

The uTLS pseudo-version pins the [upstream fix for multiple TLS key shares](https://github.com/refraction-networking/utls/commit/360383f893fbe954ff12a701b87295406abbc156). Keep the P-384 handshake regression passing when updating that dependency.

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

- **`internal/adminapi`, `internal/cli`, `internal/obs`, `internal/proto`, `internal/updater`, `internal/version` & `cmd/{server,client}`:** Loopback `Host` + Bearer auth middleware, atomic `0600` private **runtime state file** lifecycle, Win11 25H2 `ClientHello` fixture diff (`JA3`/`JA4`), structural `X.224 CR`/`CC` parsing, full-`ClientHello`-bound **knock**, **cert pin** matching, single-line `rdpbroker://` URI parsing, 8-byte v4 **session grant**, `ResolvePSK`, log redaction, GitHub Releases `ETag`/redirect/checksum/swap tests, CLI flag/daemon/attach/stop/version validation, and wire `Fuzz*` targets.
- **`internal/tui`:** Deterministic Bubble Tea `Update`/`View` state-machine coverage for client and server dashboards (foreground and `-attach`), `c` OSC 52 copy, `v`/`m`/`h` link drawer, `u` update banner/confirmation, privacy redaction, and terminal resize.
- **`internal/transport`:** `smux` v2 sessions (`ServerSession` / `ClientSession`), `ErrTargetUnreachable` preservation, half-close propagation, and pooled bidirectional relay.
- **`internal/server` & `internal/e2e`:** Drives real `server.Server` → `client.Client` pairs over loopback TCP via SOCKS5 against an in-process HTTP origin and a strict `xrdp`-like **decoy**, plus lifecycle goroutine-leak checks, `replayGuard` failure-reason attribution, `-admin`/`POST /api/v1/link`/`-pprof` HTTP enforcement, client `-daemon` reconnect/attach/stop, SOCKS5-routed self-updates, `RunPreflight`, redacted **diagnostic bundle** export, and replay `Fuzz*` targets.

## Wire contracts (v4 over TCP)

1. **Win11 25H2 `X.224`, Decoy-Proxied `X.224`, SChannel `ClientHello`, and Bound `Knock`:**
   - **Client `X.224 CR`:** 19-byte template matching captured Windows 11 25H2 `mstsc.exe` (`10.0.26100.8875`): `TPKT (03 00 00 13)`, `X.224 CR (0e e0 00 00 00 00 00)`, `RDP_NEG_REQ (01 00 08 00 0b 00 00 00)` requesting `PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX` (`0x0000000b`).
   - **Decoy-proxied `X.224`:** when `-fallback` is configured, `controlGate` pre-dials the **decoy** on every incoming TCP connection, structurally validates any compliant `X.224 CR` (supporting `Cookie: mstshash=...` / `msts=...`, `RDP_NEG_REQ`, and optional 36-byte `RDP_CORRELATION_INFO`), proxies `X.224 CR` to the **decoy**, and forwards the **decoy**'s `X.224 CC` verbatim (logging a clear warning if the **decoy** replies with non-TLS `selectedProtocol=0x0`). If dialing or exchanging `X.224` with `-fallback` fails, the server logs the error and closes the connection immediately (fail-closed). When `-fallback ""`, the server synthesizes local `X.224 CC` (`flags=0x01`, `selectedProtocol=0x01`). Clients accept any TLS-carrying `selectedProtocol` (`0x01`, `0x02`, or `0x08`).
   - **Win11 25H2 SChannel `ClientHello` (`Win11SChannelSpec`):** TLS record version `0x0301`, handshake version `0x0303`, 32-byte CSPRNG `legacy_session_id`, compression `[0x00]`, zero GREASE, zero ALPN, SNI (`0`) prepended only when `-sni` is non-empty, exact 20 cipher suites (excluding `TLS_CHACHA20_POLY1305_SHA256` `0x1303`: `0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f`), and exact 10 extensions in wire order `[43, 13, 35, 10, 11, 51, 49, 23, 65281, 45]` (`supported_versions` `[0x0304, 0x0303, 0x0302, 0x0301]`, 12 RSA-PSS-first `signature_algorithms` `[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603]`, `session_ticket`, `supported_groups` `[X25519, CurveP256, CurveP384]`, `ec_point_formats` `[0x00]`, 3-group `key_share`, `post_handshake_auth` `49`, `extended_master_secret`, `renegotiation_info`, `psk_key_exchange_modes` `[0x01]`). Direct-IP **fidelity baseline**: `JA3 = 97fdf2ec3a65cf52e01241699b677063`, `JA4 = t13i201000_2b729b4bf6f3_36bf25f296df`.
   - **Full-`ClientHello`-bound `ClientHello.Random` Knock:** client runs `BuildHandshakeState`, computes `helloDigest = SHA256(ClientHelloHandshake)` with `Random` (`[6:38]`) zeroed, injects the 32-byte **knock** `[12B nonce] || [8B big-endian UTC unix timestamp XOR HMAC-SHA256(PSK, "mask", nonce)[:8]] || [12B HMAC-SHA256(PSK, "auth", nonce, rawTS, helloDigest)[:12]]`, and re-marshals `ClientHello` preserving `SessionId` and `KeyShare`s.
   - **Verification, TLS parity & splice:** `replayGuard` enforces `±30s` clock skew (`KnockSkew`, `60s` expiry cutoff) and persists nonces to `-replay-file` with durable sync before accepting. On a valid **knock**, the server closes its idle pre-dialed **decoy** socket and completes `tls.Server` (`SessionTicketsDisabled: true`, sharing `xrdp`'s cert/key PEM and matching `0x1301` `JA4S = t130200_1301_a56c5b993250` when `xrdp` uses `Ciphersuites = TLS_AES_128_GCM_SHA256`). On a missing, tampered, stale, or replayed **knock**, `controlGate` forwards the buffered `ClientHello` to the already-past-`X.224` **decoy** socket with zero extra dial or `X.224` RTT, bounded by `MaxPendingConns = 64` (`8s` pre-auth deadline), `MaxFallbackConns = 128`, and `FallbackIdleTimeout = 5m`.
   - Client verifies `sha256(rawCerts[0])` against `-pin` before reading the **session grant**.

2. **8-byte v4 Session Grant (server → client inside TLS, big-endian):**

   | Offset | Size | Field | Notes |
   |---|---|---|---|
   | `0` | `1B` | `Version` | Must equal `4` (`GrantVersion`); clients reject any other version |
   | `1..3` | `3B` | `Flags` | Bit 0 permits application datagrams. Bit 1 permits one optional client report. Ignore unknown bits. |
   | `4..7` | `4B` | `SessionID` | Ephemeral session identifier |

3. **Stream Multiplexing & Padded Proxy Headers (`smux` v2):**
   - Authenticated connections transition directly from the **session grant** into `smux` v2 (`KeepAliveInterval = 10s`, `KeepAliveTimeout = 30s`, `MaxReceiveBuffer = 16 MiB`, `MaxStreamBuffer = 4 MiB`).
   - A client report on an eligible session occupies one stream with type `0x04`, report version `1`, a 16-byte random process value, two one-byte label lengths, then the app and system labels (up to 24 and 40 bytes). It ends at stream close and expects no reply. Missing or invalid reports leave the session unclassified.
   - Each SOCKS5 `CONNECT` stream begins with `[1B StreamTypeProxy (0x01)][SOCKS5 rawAddr][1B padLen][32..223 random padding bytes]` to smear inner TLS record sizes, followed by a 1-byte server dial-status reply (`0x00` OK, `0x01` unreachable).

4. **Application datagrams**
   - With both peers upgraded, the local listener accepts [UDP ASSOCIATE](https://www.rfc-editor.org/rfc/rfc1928#section-6) on loopback. With a v0.6.4 peer, TCP remains usable and UDP returns command unsupported. The old link remains valid. The client status field `datagrams` reports `available`, `server_upgrade_required` or `loopback_required`. An absent field gives no capability information.
   - The requested source must match the TCP peer or be unspecified. A zero port pins the first valid datagram's port. Closing the local control socket ends the association. Nonzero fragment numbers and malformed or oversized packets are rejected.
   - A UDP stream starts with type `0x03` and a SOCKS address for one fixed destination. The server checks its usual egress policy, opens a connected UDP socket and replies with the same one-byte dial status as TCP. Each direction then uses a two-byte big-endian length and a payload of 0–65,507 bytes. The local address header and payload together must fit within 65,507 bytes.
   - Per client, at most 64 associations and 128 active UDP flows can be open. Each association holds up to 32 destinations with a queue of up to 16 packets or 64 KiB per destination. Excess packets are dropped. The server limits UDP sockets to 512 across all sessions. UDP state expires after two idle minutes or a shorter configured idle timeout, even when TCP idle cleanup is off.
   - No additional public UDP listener is needed. TCP retransmission can delay subsequent packets on lossy paths. DNS and traffic selection remain the caller's responsibility. The client never retries unsupported UDP on a direct route.
   - Use `python3 -I scripts/test_application_udp.py /path/to/v0.6.4 /path/to/candidate` to exercise the four version combinations with isolated local fixtures.

## License

MIT. See [LICENSE](LICENSE).
