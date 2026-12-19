//go:build !windows

package install

import _ "embed"

//go:embed install-client.sh
var User string
