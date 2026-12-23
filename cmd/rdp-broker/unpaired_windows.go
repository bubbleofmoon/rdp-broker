//go:build windows && !pairedlauncher

package main

// Local development builds have no signed companion and stay portable.
const pairedLauncher = ""
