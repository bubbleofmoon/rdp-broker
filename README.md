# rdp-broker

Create a private connection link on a server you control. Import it on another device to route local applications through that server. The same command opens both dashboards.

## Install

**Windows** · PowerShell

```powershell
irm https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.ps1 | iex
```

If an older Windows dashboard asks for `gh.exe`, rerun the command above once. From v0.6.3, press **u** to update without GitHub CLI.

**macOS and Linux** · Terminal

```bash
curl -fsSL https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.sh | bash
```

These commands trust the downloaded installer. It verifies the release and file hashes. [Read the verification guide](REFERENCE.md#verified-installation) to check the script first or install offline.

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
| `,` | Edit the link, host, port or [network settings](REFERENCE.md#connection-performance) |
| `s` / `Shift+S` | Test speed / compare uploads (+5 MB) |
| `h` / `e` | Manage [private client history](REFERENCE.md#diagnostic-history) / export diagnostics |
| `u` | Check for an update and confirm installation |
| `q` | Detach from a background service or stop a foreground session |
| `?` | Show shortcuts |

To uninstall, open **Settings → Uninstall** or run `rdp-broker uninstall`. Confirming removes the app, its background registration, saved connections and keys.

[Downloads](https://github.com/bubbleofmoon/rdp-broker/releases/latest) · [Service setup](contrib/services/README.md) · [Technical reference](REFERENCE.md) · [License](LICENSE)
