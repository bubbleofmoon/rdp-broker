//go:build windows && pairedlauncher

package main

import _ "embed"

//go:embed paired-launcher.gz
var pairedLauncher string
