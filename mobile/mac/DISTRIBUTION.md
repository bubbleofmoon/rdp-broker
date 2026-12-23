# Distributing the Mac app

Use this checklist for a direct Developer ID distribution. The preview workflow never signs with a real identity, submits to Apple or publishes a release. Apple requires a [system extension for this distribution route](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).

## Keep the two installations independent

| Item | Development preview | Signed application |
| --- | --- | --- |
| Application | `RDP Broker Preview.app` | `RDP Broker.app` |
| Base identifier | `io.github.bubbleofmoon.rdpbroker.mac.preview` | `io.github.bubbleofmoon.rdpbroker.mac` |
| Installer | `RDP-Broker-Preview.pkg` | `RDP-Broker-macOS-universal.pkg` |
| Installation directory | `~/Applications` for the current user | `/Applications` for the signed system extension |
| User data | Application Support under the preview identifier | Application Support under the production identifier and a private Keychain item |

Both packages place one app in the selected directory and contain no installation scripts. The preview uses Apple's [current-user installation domain](https://developer.apple.com/library/archive/documentation/DeveloperTools/Reference/DistributionDefinitionRef/Chapters/Distribution_XML_Ref.html). Only a signed application can activate its provider under `Contents/Library/SystemExtensions`. The extension receives only a bounded session request over [NetworkExtension's provider session API](https://developer.apple.com/documentation/networkextension/netunnelprovidersession/starttunnel(options:)). The profile in System Settings contains a generic name and the provider bundle ID. The user's link, subscription URL and Keychain item are never put in the VPN configuration. Start connections from the app or menu bar.

Automatic recovery is limited to the current session. Registering the application with [SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice/mainapp) only opens it at login. The iOS provider retains its own App Group and on-demand policy. The Mac provider never attempts to read the logged-in user's Keychain, use the terminal client, or migrate a terminal link.

## Build gates

1. Check out the reviewed commit. Use the Go version in `mobile/go.mod`, full Xcode, and Python 3.11 or later. Run `sh mobile/scripts/bind.sh mac` on a clean Mac. Rebuild the framework whenever Go inputs change.
2. Run `bash mobile/scripts/mac.sh` and `bash mobile/scripts/mac.sh check-distribution`. The second command checks the real identifiers without borrowing production privileges. Do not distribute `layout-only.pkg` or any smoke-test package.
3. Verify the GitHub Mac and mobile checks. The Mac checks cover installation, repeat installation, startup, removal, cleanup, UI capture and an Apple silicon launch of the same downloaded artifacts. The shared mobile tests exercise the packet bridge. Only a signed device can establish the real Mac system tunnel.
4. Prepare Developer ID provisioning profiles for the production base ID and its `.tunnel` extension. Enable Network Extensions with `packet-tunnel-provider-systemextension` on both targets and System Extension installation on the host. The Mach service uses the Mac app group `TEAMID.io.github.bubbleofmoon.rdpbroker.mac.ipc`. Only the host has the app's own Keychain group. Check the [App Groups naming rules](https://developer.apple.com/documentation/xcode/configuring-app-groups) and [system extension activation requirements](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers).
5. Install the Developer ID Application and Developer ID Installer identities in a local signing keychain. Create a [notarytool Keychain profile](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) locally. Keep profiles, credentials, certificate files and notarization logs outside the checkout.

The following variables refer to local prerequisites. No certificate or password belongs in a command line, a ticket or a CI secret for the preview workflow.

| Variable | Expected value |
| --- | --- |
| `MAC_TEAM_ID` | Ten-character Apple team identifier |
| `MAC_VERSION` | Stable version without the leading `v`, matching the intended GitHub release |
| `MAC_BUILD_NUMBER` | Increasing integer, including when updating the embedded extension |
| `APP_PROFILE` and `EXTENSION_PROFILE` | Absolute paths to the two Developer ID provisioning profiles |
| `APP_IDENTITY` and `INSTALLER_IDENTITY` | Full local identity names with the same team ID |
| `NOTARY_PROFILE` | Existing local notarytool profile name |

Only after authorizing submission, run the following on the signing Mac outside CI.

```bash
bash mobile/scripts/mac.sh distribute --sign-and-notarize
```

The command checks profile expiration and entitlements, signs the extension before the host, builds a signed installer, inspects its expanded contents, submits it to Apple, waits for acceptance, staples the ticket and checks Gatekeeper. See [Apple's packaging guidance](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution). It does not publish anything to GitHub.

## Signed-device checks before distribution

- Start on a fresh account. Cancel a link import, then save a valid private test link. Confirm that no link, QR or user credential is visible in logs or VPN preferences. Reject system extension approval and VPN consent separately. Verify the application can retry.
- Connect and confirm the system status on an authorized test server. Check IPv4, IPv6, DNS, TCP and UDP with a controlled peer. Compare global and explicit network routes. Try an unsupported list and a failed subscription refresh. The prior active route set must survive.
- Test sleep, wake and interface changes with recovery off and on. Stop while connecting and recovering. Reopen and log in again. An explicit stop must persist. Check that closing the window leaves the menu bar functional.
- Test an upgrade, a changed installer, a different signing team, an older package and a missing native asset. For this independent native channel use the exact stable filename in the table and a GitHub release asset with a SHA-256 digest. The app requires the selected tag, an explicit approval, digest, Apple installer signature, same team, Gatekeeper assessment, package identifier and version. It never runs downloaded scripts. Mac terminal assets remain governed by the [existing signed release manifest](../../REFERENCE.md#verified-installation).
- Refuse removal and confirm credentials are recoverable. If macOS requests a restart, complete it before retrying. Check the app's VPN, login item, Keychain entry, rule files and extension after approved removal. System extensions are installed system-wide. Coordinate removal with any other users of the same app on this Mac.
