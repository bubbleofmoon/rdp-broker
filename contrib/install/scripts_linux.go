// Package install embeds the installer used to manage the system service
// locally, including offline removal without downloading another script.
package install

import _ "embed"

//go:embed install-server.sh
var Server string
