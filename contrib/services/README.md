# OS Service Templates (`rdp-broker`)

> **Automated setup & TUI toggle:** For normal setup, use `rdp-broker -autostart=on` (or press `b` inside the interactive client TUI) or the installer scripts under [`contrib/install/`](../install/).

Register autostart from an installation that only the account owner or system administrators can modify. The check covers the executable and its parent directories. After upgrading an existing registration from a shared writable location, install a trusted copy in a protected directory and register it again so the service points to that copy.

> **Generated client templates:** `rdp-broker-client.service`, `com.bubbleofmoon.rdp-broker-client.plist`, and `rdp-broker-client-task.xml` are generated directly from the `internal/autostart` adapters and verified against drift in tests (`rdp-broker-server.service` stays hand-written). Regenerate them with `cd rdp-broker && go generate ./internal/autostart`.

`rdp-broker -daemon` runs non-forking and headlessly with an ephemeral loopback **admin API** (`127.0.0.1:0` unless `-admin` is specified), a pinned TLS identity and per-boot client certificate, a per-boot 256-bit Bearer token, and a `0600` **runtime state file** (`client-daemon.json` under the OS user config directory, or `-state-file`). Neither `PSK` nor **connection links** are ever written to the **runtime state file**.

Stop a running daemon from any shell with this command.

```bash
rdp-broker -stop
```

> **Keep secrets out of process arguments:** Store your **connection link** in a `0600` `-link-file` (or `EnvironmentFile` on servers when needed) rather than passing `-link` or `-psk` directly in service `ExecStart` / `Arguments`.

---

## Linux (`systemd --user` client daemon)

Template: [`rdp-broker-client.service`](rdp-broker-client.service)

```bash
mkdir -p ~/.local/bin ~/.config/rdp-broker ~/.config/systemd/user
cp bin/rdp-broker ~/.local/bin/rdp-broker
chmod 0755 ~/.local/bin/rdp-broker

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

Use **Create a link with systemd** in the dashboard for a new standalone installation. The manual example below is for an existing xrdp deployment and requires the same TLS identity as xrdp.

Template: [`rdp-broker-server.service`](rdp-broker-server.service)

```bash
sudo install -m 0755 bin/rdp-broker /usr/local/bin/rdp-broker
sudo groupadd --system rdp-broker
sudo useradd --gid rdp-broker --no-create-home --shell /usr/sbin/nologin rdp-broker-svc

sudo mkdir -p /etc/rdp-broker /var/lib/rdp-broker
sudo chown root:rdp-broker /etc/rdp-broker
sudo chmod 0750 /etc/rdp-broker
sudo sh -c 'umask 077; set -C; id -u rdp-broker-svc > /etc/rdp-broker/service.uid'
sudo chown rdp-broker-svc:rdp-broker /var/lib/rdp-broker
sudo chmod 0750 /var/lib/rdp-broker

# For a new installation, provision the matching, trusted xrdp pair.
sudo install -d -m 0700 /etc/rdp-broker/xrdp-credentials /etc/rdp-broker/xrdp-credentials/pair.manual
sudo install -m 0400 /etc/xrdp/cert.pem /etc/rdp-broker/xrdp-credentials/pair.manual/cert.pem
sudo install -m 0400 /etc/xrdp/key.pem /etc/rdp-broker/xrdp-credentials/pair.manual/key.pem

sudo sh -c 'umask 027; printf "%s\n" "replace-with-strong-psk" > /etc/rdp-broker/psk'
sudo chown root:rdp-broker /etc/rdp-broker/psk
sudo chmod 0640 /etc/rdp-broker/psk

sudo cp contrib/services/rdp-broker-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rdp-broker-server.service
```

Open the dashboard with `rdp-broker`. Press **u** for a verified live update. Only the installed systemd unit supports hot handoff. The previous server keeps its established sessions until they close. The server unit uses systemd 247 or newer for xrdp credentials. At service start, systemd makes the xrdp certificate and private key available in the unit's credentials directory. Keep their original files and the paths leading to them under trusted administrative ownership. The service reads the broker PSK through its primary group and writes its runtime state under `/var/lib/rdp-broker`.

The template drops all Linux capabilities. The installer reads `net.ipv4.ip_unprivileged_port_start` (default 1024) and grants only `CAP_NET_BIND_SERVICE` when a numeric `--listen` or `--admin` port requires it. Port 0 requests an ephemeral port. Rerun the installer after changing the port threshold. For a manual unit with a privileged port, use `systemctl edit rdp-broker-server.service` and add the following settings.

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

Use the installer to upgrade a previous installation. It locks the old `rdp-broker` account, removes its group memberships and known xrdp ACLs, and reserves its numeric UID because past releases did not record rotated key paths. The new service runs as `rdp-broker-svc`. If an older installer already deleted the old account, audit any keys and backups that retained ACLs for its former UID. The installer snapshots the validated pair into a root-only directory. Rerun it after xrdp certificate or key rotation so both endpoints use the same TLS identity. Switching to no-decoy and uninstalling remove the snapshots.

To open an interactive **attach session** against the running `systemd` server:

```bash
rdp-broker
```

---

## macOS (`launchd` user agent)

Template: [`com.bubbleofmoon.rdp-broker-client.plist`](com.bubbleofmoon.rdp-broker-client.plist)

1. Install the binary and store your **connection link** in a `0600` file:

   ```bash
   sudo install -m 0755 bin/rdp-broker /usr/local/bin/rdp-broker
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
   rdp-broker -stop
   launchctl bootout "gui/$(id -u)/com.bubbleofmoon.rdp-broker-client"
   ```

---

## Windows

Install the signed Windows pair with the [published PowerShell installer](https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.ps1). Run `rdp-broker`, paste a pinned link and review the local port. Choose **Enter** for a one-time connection or **y** to save and enable background startup.

- Approving the Windows elevation prompt installs the `rdp-broker` service in Program Files. The service runs under LocalService with its own service SID, outside desktop sessions. The installing user can manage the service. The protected configuration lives in a restricted registry key under `HKLM\SOFTWARE\rdp-broker`. The machine-level data protection API protects its contents at rest. The application also keeps the saved personal link under the user's protected `%APPDATA%\rdp-broker` directory.
- Declining UAC registers a visible `rdp-broker-client` login task scoped to the current user. Both the logon trigger and principal use the current user's SID. The installer supplies `rdp-broker-background.exe`, a GUI-subsystem launcher that starts the console application without creating a console window. A registration error is reported. It does not silently switch the service to another account.
- To select the login task explicitly on a fresh installation, save the link with the installer and use `-Start`. For an existing saved link, use `rdp-broker -autostart=start` when the Windows service is absent. The adapter stages a UTF-16LE document with a matching declaration and BOM. The checked-in [template](rdp-broker-client-task.xml) is a human-readable example with placeholders, not an importable task for a specific user.
- Run `rdp-broker` again to attach. A stopped, enabled login task starts automatically when you open the dashboard. If it fails, check the displayed reason and retry. **q** detaches when the header shows **ATTACH**. In **FOREGROUND** it stops the connection. Stop with `rdp-broker -stop`. Check the registration with `rdp-broker -autostart=status`. Removing the native service requests administrator approval. Uninstall from **,** → **Shift+D** or use `rdp-broker uninstall`.

For local security and offline installation details, see the [technical reference](../../REFERENCE.md#verified-installation).
