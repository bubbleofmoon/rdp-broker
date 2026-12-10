# OS Service Templates (`rdp-broker`)

> **Automated setup & TUI toggle:** For normal setup, use `rdp-broker-client -autostart=on` (or press `b` inside the interactive client TUI) or the installer scripts under [`contrib/install/`](../install/).
>
> **Generated client templates:** `rdp-broker-client.service`, `com.bubbleofmoon.rdp-broker-client.plist`, and `rdp-broker-client-task.xml` are generated directly from the `internal/autostart` adapters and verified against drift in tests (`rdp-broker-server.service` stays hand-written). Regenerate them with `cd rdp-broker && go generate ./internal/autostart`.

`rdp-broker-client -daemon` runs non-forking and headlessly with an ephemeral loopback **admin API** (`127.0.0.1:0` unless `-admin` is specified), a per-boot 256-bit Bearer token, and a `0600` **runtime state file** (`client-daemon.json` under the OS user config directory, or `-state-file`). Neither `PSK` nor **connection links** are ever written to the **runtime state file**.

To stop a running daemon from any shell:

```bash
rdp-broker-client -stop
```

> **Keep secrets out of process arguments:** Store your **connection link** in a `0600` `-link-file` (or `EnvironmentFile` on servers when needed) rather than passing `-link` or `-psk` directly in service `ExecStart` / `Arguments`.

---

## Linux (`systemd --user` client daemon)

Template: [`rdp-broker-client.service`](rdp-broker-client.service)

```bash
mkdir -p ~/.local/bin ~/.config/rdp-broker ~/.config/systemd/user
cp bin/rdp-broker-client ~/.local/bin/rdp-broker-client
chmod 0755 ~/.local/bin/rdp-broker-client

umask 077
printf '%s\n' 'rdpbroker://<psk>@<host>:3389?pin=<hex>' > ~/.config/rdp-broker/client.link

sed "s/REPLACE_WITH_USERNAME/$USER/g" contrib/services/rdp-broker-client.service \
  > ~/.config/systemd/user/rdp-broker-client.service
systemctl --user daemon-reload
systemctl --user enable --now rdp-broker-client.service
systemctl --user status rdp-broker-client.service
```

Optional: allow the user service to keep running after logout:

```bash
sudo loginctl enable-linger "$USER"
```

---

## Linux (`systemd` server)

Template: [`rdp-broker-server.service`](rdp-broker-server.service)

```bash
sudo install -m 0755 bin/rdp-broker-server-linux-amd64 /usr/local/bin/rdp-broker-server
sudo useradd --system --no-create-home --shell /usr/sbin/nologin rdp-broker || true
# Prefer a scoped POSIX ACL on the xrdp key (fallback: ssl-cert group + SupplementaryGroups=ssl-cert).
# If /etc/xrdp/key.pem is a symlink (e.g. to /etc/ssl/private/ssl-cert-snakeoil.key), also grant rx on its real parent directory and verify readability as rdp-broker.
USE_SSL_CERT_GROUP=0
KEY_REAL="$(readlink -f /etc/xrdp/key.pem 2>/dev/null || printf '/etc/xrdp/key.pem')"
KEY_DIR="$(dirname "$KEY_REAL")"
if command -v setfacl >/dev/null 2>&1; then
  sudo setfacl -m u:rdp-broker:rx /etc/xrdp || true
  [ "$KEY_DIR" = "/etc/xrdp" ] || sudo setfacl -m u:rdp-broker:rx "$KEY_DIR" || true
  sudo setfacl -m u:rdp-broker:r "$KEY_REAL" || true
fi
if ! sudo -u rdp-broker test -r /etc/xrdp/key.pem; then
  sudo usermod -a -G ssl-cert rdp-broker
  USE_SSL_CERT_GROUP=1
fi

sudo mkdir -p /etc/rdp-broker /var/lib/rdp-broker
sudo chown root:rdp-broker /etc/rdp-broker
sudo chmod 0750 /etc/rdp-broker
sudo chown rdp-broker:rdp-broker /var/lib/rdp-broker
sudo chmod 0750 /var/lib/rdp-broker

sudo sh -c 'umask 027; printf "%s\n" "replace-with-strong-psk" > /etc/rdp-broker/psk'
sudo chown root:rdp-broker /etc/rdp-broker/psk
sudo chmod 0640 /etc/rdp-broker/psk

sudo cp contrib/services/rdp-broker-server.service /etc/systemd/system/
if [ "$USE_SSL_CERT_GROUP" -eq 1 ]; then
  sudo sed -i 's/^#SupplementaryGroups=ssl-cert$/SupplementaryGroups=ssl-cert/' /etc/systemd/system/rdp-broker-server.service
fi
sudo systemctl daemon-reload
sudo systemctl enable --now rdp-broker-server.service
```

The unit runs with `User=rdp-broker` and `Group=rdp-broker` so the service account can traverse `/etc/rdp-broker` (`0750 root:rdp-broker`) and read `/etc/rdp-broker/psk` (`0640 root:rdp-broker`), while using scoped POSIX ACLs on `/etc/xrdp/key.pem` by default (only uncommenting `SupplementaryGroups=ssl-cert` if `setfacl` cannot grant read access and `ssl-cert` fallback is needed). Because the `rdp-broker` system account is created with `--no-create-home`, the unit passes `-state-file /var/lib/rdp-broker/server-daemon.json` so the server writes its `0600` **runtime state file** (owned by `rdp-broker:rdp-broker`) inside `StateDirectory=rdp-broker` (`/var/lib/rdp-broker`).

To open an interactive **attach session** against the running `systemd` server:

```bash
sudo -u rdp-broker rdp-broker-server -attach -state-file /var/lib/rdp-broker/server-daemon.json
```

---

## macOS (`launchd` user agent)

Template: [`com.bubbleofmoon.rdp-broker-client.plist`](com.bubbleofmoon.rdp-broker-client.plist)

1. Install the binary and store your **connection link** in a `0600` file:

   ```bash
   sudo install -m 0755 bin/rdp-broker-client /usr/local/bin/rdp-broker-client
   mkdir -p ~/.config/rdp-broker ~/Library/LaunchAgents ~/Library/Logs
   umask 077
   printf '%s\n' 'rdpbroker://<psk>@<host>:3389?pin=<hex>' > ~/.config/rdp-broker/client.link
   ```

2. Copy the plist and replace `REPLACE_WITH_USERNAME` with your macOS short username (`$USER`):

   ```bash
   sed "s/REPLACE_WITH_USERNAME/$USER/g" contrib/services/com.bubbleofmoon.rdp-broker-client.plist \
     > ~/Library/LaunchAgents/com.bubbleofmoon.rdp-broker-client.plist
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.bubbleofmoon.rdp-broker-client.plist
   ```

3. Stop or unload:

   ```bash
   rdp-broker-client -stop
   launchctl bootout "gui/$(id -u)/com.bubbleofmoon.rdp-broker-client"
   ```

---

## Windows (Task Scheduler & Hidden Background Launch)

Template: [`rdp-broker-client-task.xml`](rdp-broker-client-task.xml)

### Option A: Task Scheduler (runs hidden at logon)

1. Place `rdp-broker-client.exe` in `%LOCALAPPDATA%\rdp-broker\rdp-broker-client.exe` and write your **connection link** to `%APPDATA%\rdp-broker\client.link` with a protected owner-only NTFS DACL (for example via `RDP_BROKER_LINK` + `rdp-broker-client.exe -autostart=on`, or manually without placing the PSK in shell history):

   ```powershell
   New-Item -ItemType Directory -Force -Path "$env:LOCALAPPDATA\rdp-broker", "$env:APPDATA\rdp-broker" | Out-Null
   Copy-Item bin\rdp-broker-client.exe "$env:LOCALAPPDATA\rdp-broker\rdp-broker-client.exe"
   $secLink = Read-Host -AsSecureString -Prompt "rdpbroker:// link"
   $env:RDP_BROKER_LINK = (New-Object System.Net.NetworkCredential("", $secLink)).Password
   & "$env:LOCALAPPDATA\rdp-broker\rdp-broker-client.exe" -autostart=on
   Remove-Item Env:RDP_BROKER_LINK
   ```

2. Import and start the scheduled task:

   ```powershell
   schtasks.exe /Create /TN "rdp-broker-client" /XML contrib\services\rdp-broker-client-task.xml /F
   schtasks.exe /Run /TN "rdp-broker-client"
   ```

### Option B: Ad-hoc hidden background launch (PowerShell)

```powershell
Start-Process -FilePath "$env:LOCALAPPDATA\rdp-broker\rdp-broker-client.exe" `
  -ArgumentList @("-daemon", "-link-file", "$env:APPDATA\rdp-broker\client.link", "-socks", "127.0.0.1:1080") `
  -WindowStyle Hidden
```

Stop the running background daemon cleanly from any terminal:

```powershell
& "$env:LOCALAPPDATA\rdp-broker\rdp-broker-client.exe" -stop
```
