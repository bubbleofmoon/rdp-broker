# rdp-broker

Create a private connection link on a server you control. Import it on another device to route local applications through that server. The same command opens both dashboards.

## Install

**Windows** · PowerShell

```powershell
irm https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.ps1 | iex
```

If an older Windows dashboard asks for `gh.exe`, rerun the command above once. From v0.6.3, press **u** to update without GitHub CLI.

**Linux** · Bash

```bash
curl -fsSL https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.sh | bash
```

These commands trust the downloaded installer. It verifies the release and file hashes. [Read the verification guide](REFERENCE.md#verified-installation) to check the script first or install offline.

Open a new terminal on Linux if the installer updated PATH. [Upgrading from v0.5 or earlier?](REFERENCE.md#upgrade-from-the-split-executables)

**Mac** · [Preview downloads and instructions](mobile/mac/README.md)

For the terminal, extract `rdp-broker-terminal-mac.zip` and open `Install.command`. Reopen Terminal and type `rdp-broker`. Remove it with `rdp-broker uninstall`. This preview works without Homebrew or GitHub CLI. The published v0.7.1 installer still needs `gh`.

The separate **RDP Broker Preview** app runs on Intel and Apple silicon with macOS 14 or later. The development package supports interface and rule previews. Live system VPN connections require an Apple-authorized build.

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

| Key | Action |
| --- | --- |
| `,` | Edit the link, host, port or [network settings](REFERENCE.md#connection-performance) |
| `s` / `Shift+S` | Test speed / compare uploads (+5 MB) |
| `h` / `e` | Manage [private client history](REFERENCE.md#diagnostic-history) / export diagnostics |
| `u` | Check for an update and confirm installation |
| `q` | Detach from a background service or stop a foreground session |
| `?` | Show shortcuts |

To uninstall, open **Settings → Uninstall**. Confirming removes the app, its background registration, saved connections and keys.

[Downloads](https://github.com/bubbleofmoon/rdp-broker/releases/latest) · [Service setup](contrib/services/README.md) · [Technical reference](REFERENCE.md) · [License](LICENSE)
