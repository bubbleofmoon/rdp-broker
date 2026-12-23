# rdp-broker

Create a private connection link on a server you control. Import it on another device to route local applications through that server. The same command opens both dashboards.

## Install

Copy one line for your platform. These commands install **v0.7.4**. They show download speeds, check the installer before running it and verify the signed release. If GitHub stalls for 5 seconds, the installer switches to the mirror for the rest of this run.

**Windows** · PowerShell with `curl.exe`

<!-- install:windows:auto -->
```powershell
&{$u='https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/2b8229d6a92d14092d2b52b04bef5553a3e82c71/contrib/install/install-client.ps1';'Installer | GitHub';$s=curl.exe -q -f --max-filesize 131072 -m 5 $u;$m=$LASTEXITCODE -in 6,7,18,28,52,55,56,92 -and !($env:RDP_BROKER_NO_MIRROR -and $env:RDP_BROKER_NO_MIRROR -ne '0');if($m){ 'Installer | gh-proxy.com';$s=curl.exe -q -f --max-filesize 131072 -m 12 "https://gh-proxy.com/$u"};if($LASTEXITCODE){throw "Installer download failed"};$s=($s -join "`n")+"`n";$b=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s));if((Get-FileHash -InputStream $b -Algorithm SHA256).Hash -ne '67126d462df48e95ebafe8ecd107e2e2f0c30d1675dfcd584591d138a2f412ff'){throw 'Installer hash mismatch'};&([scriptblock]::Create($s)) -Bootstrap -MirrorOnly:$m}
```

Or [download the Windows EXE](https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/rdp-broker-windows-amd64.exe) and double-click it. Choose **Install and open** to add `rdp-broker` to your user PATH, or **Run once**. The download includes its matching launcher. Opening it again reuses the installed app.

If **u** says an older service is current, rerun the command above once and approve the service update. From v0.7.3, **u** can sync an older service to the installed app even while offline.

**macOS and Linux** · Terminal

<!-- install:unix:auto -->
```bash
(u=https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/2b8229d6a92d14092d2b52b04bef5553a3e82c71/contrib/install/install-client.sh; echo 'Installer | GitHub'; m=--bootstrap; s=$(curl -q -f --max-filesize 131072 -m 5 "$u") || { case $? in 6|7|18|28|52|55|56|92) ;; *) exit 1;; esac; [ "${RDP_BROKER_NO_MIRROR:-0}" = 0 ] || exit 1; echo 'Installer | gh-proxy.com'; m=--mirror-only; s=$(curl -q -f --max-filesize 131072 -m 12 "https://gh-proxy.com/$u") || exit 1; }; h=$(printf '%s\n' "$s" | (/usr/bin/shasum -a 256 2>/dev/null || sha256sum)) && [ "${h%% *}" = 63e5719f3060bea2633a6e29ca8841d7f7431286a6b0d401386fd66bcb3fb303 ] || { echo 'Installer hash mismatch' >&2; exit 1; }; printf '%s\n' "$s" | bash -s -- "$m")
```

<details>
<summary><strong>Use the mirror from the first download</strong> · Skip the GitHub wait</summary>

The following commands use GH-Proxy for the installer and all release files. If the mirror fails, installation stops. The same script checksum and signature checks apply.

**Windows** · PowerShell with `curl.exe`

<!-- install:windows:mirror -->
```powershell
&{$u='https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/2b8229d6a92d14092d2b52b04bef5553a3e82c71/contrib/install/install-client.ps1';if($env:RDP_BROKER_NO_MIRROR -and $env:RDP_BROKER_NO_MIRROR -ne '0'){throw 'Mirror disabled'}; 'Installer | gh-proxy.com';$s=curl.exe -q -f --max-filesize 131072 -m 12 "https://gh-proxy.com/$u";if($LASTEXITCODE){throw "Installer download failed"};$s=($s -join "`n")+"`n";$b=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s));if((Get-FileHash -InputStream $b -Algorithm SHA256).Hash -ne '67126d462df48e95ebafe8ecd107e2e2f0c30d1675dfcd584591d138a2f412ff'){throw 'Installer hash mismatch'};&([scriptblock]::Create($s)) -MirrorOnly}
```

**macOS and Linux** · Terminal

<!-- install:unix:mirror -->
```bash
(u=https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/2b8229d6a92d14092d2b52b04bef5553a3e82c71/contrib/install/install-client.sh; [ "${RDP_BROKER_NO_MIRROR:-0}" = 0 ] || { echo 'Mirror disabled' >&2; exit 1; }; echo 'Installer | gh-proxy.com'; m=--mirror-only; s=$(curl -q -f --max-filesize 131072 -m 12 "https://gh-proxy.com/$u") || exit 1; h=$(printf '%s\n' "$s" | (/usr/bin/shasum -a 256 2>/dev/null || sha256sum)) && [ "${h%% *}" = 63e5719f3060bea2633a6e29ca8841d7f7431286a6b0d401386fd66bcb3fb303 ] || { echo 'Installer hash mismatch' >&2; exit 1; }; printf '%s\n' "$s" | bash -s -- "$m")
```

</details>

The mirror can see your IP address and public file paths. [How downloads work and how to disable the mirror](REFERENCE.md#verified-installation).

Open a new terminal if the installer updated PATH. On Intel and Apple silicon Macs, v0.7.2 and later install and update without Homebrew or GitHub CLI. If an older installer reported a Cellar permissions error, rerun the command above once. Leave Homebrew permissions unchanged. [Upgrading from v0.5 or earlier?](REFERENCE.md#upgrade-from-the-split-executables)

**OpenWrt** · x86/64

Download the [IPK or APK bundle](contrib/openwrt/README.md) for your router. Verify and extract the archive, then run `sh ./install.sh` on the router. Open **LuCI → Services → RDP Broker** to import your link.

## Open

```
rdp-broker
```

1. **On the server**, choose **Create a link**, enter the public host and confirm the TCP port. Choose **systemd** on Linux to keep it running after logout. Press **c** to copy the private link.
2. **On your computer**, paste the link and press **Enter** to review it. Press **y** to save and connect, or **Enter** to connect once. Use the local address shown in the dashboard.

On Windows, saving a link requests permission to install a background service. Decline the prompt to run at sign-in instead. Keep the link private. Anyone with it can use your connection.

Check the dashboard header before closing the window. **ATTACH** means the background client stays running. **FOREGROUND** stops when you quit. Opening `rdp-broker` starts your existing Windows login task if needed and attaches to it.

Press an arrow key or click **Actions**. Type to filter, then press **Enter** to open or **Esc** to go back.

**Switch servers** · In the client dashboard, press **c** or choose **Actions → Saved servers**. Press **a** to add a link without interrupting the current connection. Choose a server with **↑/↓** or click its name, then confirm the switch. Your local port and network settings stay the same.

| Key | Action |
| --- | --- |
| `c` | [Saved servers](REFERENCE.md#saved-servers) on the client, copy the link on the server |
| `t` | On the server, see [online clients and traffic](REFERENCE.md#online-clients-and-traffic). Press `r` there to set the monthly reset day. |
| `,` | Edit the link, host, port or [network settings](REFERENCE.md#connection-performance) |
| `s` / `Shift+S` | Test speed / compare uploads (+5 MB) |
| `h` / `e` | Manage [private client history](REFERENCE.md#diagnostic-history) / export diagnostics |
| `u` | Sync an older Windows service or check for a verified update |
| `q` | Detach from a background service or stop a foreground session |
| `?` | Show shortcuts |

To uninstall, open **Settings → Uninstall** or run `rdp-broker uninstall`. Confirming removes the app, its background registration, saved connections and keys.

[Downloads](https://github.com/bubbleofmoon/rdp-broker/releases/latest) · [Service setup](contrib/services/README.md) · [Technical reference](REFERENCE.md) · [License](LICENSE)
