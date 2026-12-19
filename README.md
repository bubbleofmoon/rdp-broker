# rdp-broker

Manage private connections between your devices from a terminal. Create a connection link on a server you control, then use it on another device to route local applications through that server.

[Download the latest release](https://github.com/bubbleofmoon/rdp-broker/releases/latest) · [Setup guide](REFERENCE.md#run--deploy) · [Background services](contrib/services/README.md)

## Connect two devices

1. **On the server**, open the dashboard and press `c` to copy the connection link. Press `v` to inspect it and `h` to set the public host if needed.
2. **On your device**, load the link using the [client instructions](REFERENCE.md#3-client-one-line-share-link-or-explicit-pin). Point your application at `127.0.0.1:1080`.
3. **Check the connection** in the dashboard. Press `d` for diagnostics or `?` for shortcuts.

Keep connection links private. Anyone with a link can use that connection.

## Platforms

Windows, Linux and macOS. The [technical reference](REFERENCE.md) covers networking, verification, configuration and building from source.

[MIT license](LICENSE)
