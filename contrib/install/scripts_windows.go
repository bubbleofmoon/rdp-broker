// Package install contains the offline installer used for removal.
package install

import _ "embed"

//go:embed install-client.ps1
var User string
