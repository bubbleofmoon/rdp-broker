# RDP Broker for OpenWrt

One **x86_64** router can serve multiple devices. The LuCI page saves one private connection and can register one local node. PassWall chooses devices, DNS behavior and destinations. You do not need to install a client on each selected device.

## Choose an archive

| Firmware | Package manager | Release bundle |
| --- | --- | --- |
| OpenWrt 24.10 | opkg | [IPK for x86/64](https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz) |
| Kwrt 25.12-SNAPSHOT | opkg | [Same IPK bundle](https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz) |
| OpenWrt 25.12 | apk | [APK for x86/64](https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/rdp-broker-openwrt-25.12-x86_64-apk.tar.gz) |

Check the target and firmware in **Status → Overview**. Run `command -v opkg` and `command -v apk` when unsure. The APKs are OpenWrt packages. They cannot be installed on a phone. Other architectures and firmware combinations have not been verified.

Use a router with LuCI and rpcd. For device selection, install PassWall and a compatible Xray or sing-box backend first. The page checks standard binary locations. You can also run the local client without adding a PassWall node. Do not mix files from different builds.

## Verify the download

On a trusted computer, verify the [release](https://github.com/bubbleofmoon/rdp-broker/releases/latest) manifest and the chosen bundle before running its installer. For example, with GitHub CLI in an empty directory, set the tag and archive name to match your download.

```sh
repo=bubbleofmoon/rdp-broker
tag=v0.7.2
bundle=rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz
gh release download "$tag" -R "$repo" -p "$bundle" -p SHA256SUMS.txt -p SHA256SUMS.txt.sigstore.json
gh attestation verify SHA256SUMS.txt --bundle SHA256SUMS.txt.sigstore.json --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" --deny-self-hosted-runners &&
  sha256sum "$bundle" | grep -Fx -f - SHA256SUMS.txt
```

Continue only if both checks succeed and the matching SHA-256 line is printed. Transfer that archive to the router and compare its digest again. GitHub CLI is not required on the router.

## Install and connect

1. Check **Status → Overview** for firmware and target. Allow free space for both the installed executable and the temporary package files during an upgrade. The installed core takes about 11 MiB on the tested images.
2. Verify the archive's SHA-256 against the value from its trusted source. Extract the matching archive in a private directory on the router. Run the following from that directory in an administrative shell.

   ```sh
   sh ./install.sh
   ```

   The installer checks the full package set. For APKs, it uses the package manager and a temporary directory containing the public build key. It does not change the router's permanent trust list. The enclosed checksums and key cannot establish the origin of the archive by themselves.

3. Open **Services → RDP Broker** in an authenticated, trusted HTTPS session. Refresh the menu if necessary. Paste a private connection link, choose an unused local port, and review **Connect at startup** and **Add “RDP Broker” to PassWall**. Confirm **Save and connect**. A check mark in the preview is a proposed change until you confirm.
4. Check the live state. **Connected** means the client authenticated with its server. **TCP + UDP** means that the active client and server support application datagrams. A v0.6.4 server accepts TCP using the same link and requires an upgrade for UDP. Applications that require UDP receive an unsupported response on a TCP-only connection.
5. Choose **Select devices in PassWall**. In its Access control page, pick the source devices and the **RDP Broker** node. Check the existing default, port filters, DNS and IPv6 policy before applying. Test one selected device and one unselected device. This client does not enforce a universal traffic block. PassWall and the operating system determine how traffic outside the node is handled.

The listener is bound to IPv4 loopback on the router. It has no separate local application password. Keep the router and its administrative accounts trusted. The private link is stored in an administrator-only connection file. Runtime management uses a dedicated account and authenticated local requests. Keep backups private and avoid distributing the connection link, private keys or raw configuration.

## Change, upgrade or remove

- Leave the link blank while editing to keep the saved link. A change can interrupt connections. On apply failure, the page attempts to restore the last working connection. If recovery fails, the page explicitly reports it.
- PassWall stores the local endpoint and an ownership marker. A repeated save reuses the same node. Apply or discard your pending PassWall edits before changing this integration. Switch references away from the node before changing its port or removing it. If a node has been edited externally, review it there first. An unrelated node named **RDP Broker** is never overwritten.
- **Stop** leaves the boot preference intact. **Remove connection** removes the unused managed node, disables startup and deletes the private connection. Keep the page installed if you intend to add a link later.
- To upgrade, use a newer matching package pair and rerun the installer. A running client restarts and may briefly disconnect. An explicitly stopped client stays stopped until started manually or a configured boot. On Kwrt 25.12-SNAPSHOT with opkg, v0.7.1 also restores a manually running client when automatic startup is off. If an earlier upgrade left your client stopped, choose **Start** once in LuCI.
- To uninstall both packages, run the installed command below and confirm. Use this guarded command before any package-manager removal so it can report outstanding node references. Do not force a removal. Native package managers differ in how they handle failed removal hooks.

   ```sh
   rdp-broker-core uninstall
   ```

   This leaves other packages and policies alone. OpenWrt manages the dedicated service account separately. The command does not delete third-party account or service definitions.

## Build from source

Use a **dedicated** official OpenWrt SDK for each x86/64 firmware line. The build writes its own staging recipe, changes the SDK package selections and uses its signing identity. Use a clean output directory. The host needs the Go version in the module, the normal SDK prerequisites and a private build location. Keep the SDK's private signing material off the router.

```sh
sh scripts/build_openwrt.sh "$SDK" "$OUTPUT"
```

The build uses the package version in the OpenWrt Makefile. Set `BROKER_VERSION` to override it and increment `BROKER_RELEASE` when rebuilding the same version for upgrades. The package manager owns updates for the router client. Run `sh scripts/check_openwrt.sh` on Linux for offline checks. The release workflow checks the selected tag against the package version and runs `sh scripts/release_openwrt.sh "$tag" dist`. This downloads the two pinned SDKs, checks each digest, builds and checks both package sets and confirms the core binary is identical across them. Locally built APKs use a new build key and differ from the attested release archives.

## Offline validation

Run the four-peer compatibility test from the repository root with a trusted v0.6.4 executable and a newly built Linux executable.

```sh
python3 -I scripts/test_application_udp.py "$LEGACY" "$CANDIDATE"
```

For the router lab, use a non-root Linux account, Go, Python 3, QEMU with the stream network backend, and mkfs.ext4. Supply a clean test-only OpenWrt x86/64 **ext4 combined** raw image with its matching kernel, serial console, LuCI, PassWall, working package dependencies, nftables support for device ACLs and either Xray or sing-box. Start with PassWall disabled and no personal configuration, saved connection or installed RDP Broker packages. A smaller stock image from the same firmware line can serve as the peer image.

```sh
python3 -I scripts/test_openwrt.py --version 25.12 \
  --kernel "$KERNEL" --image "$TEST_ROUTER" --peer-image "$STOCK_IMAGE" \
  --packages "$OUTPUT" --prior "$OLDER_BUILD" "$INTERMEDIATE_BUILD" \
  --server "$CANDIDATE" --legacy "$LEGACY"
```

Use 24.10 with matching inputs for IPK. Each output directory must contain exactly one matching pair, its installer and the checksum manifest. The optional earlier builds exercise two upgrades and reboot. With only one build, omit `--prior`. All inputs must come from trusted sources. The harness copies the images and uses only private Unix sockets between four guests. It compares the TCP and UDP source seen by an isolated echo endpoint before and after a simulated operator selection. Its development-only server permissions must stay confined to this lab. The test does not measure WAN latency, calls or game performance.
