//go:build linux && !android

package client

import (
	"bytes"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Read only the distribution code and numeric version. Never send a
// hostname, kernel build string, custom distribution name or architecture.
func distributionRelease(raw []byte) string {
	var name, release string
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, _ := strings.Cut(line, "=")
		value = strings.Trim(value, "\"'")
		switch key {
		case "ID":
			name = map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "openwrt": "OpenWrt", "alpine": "Alpine", "fedora": "Fedora", "centos": "CentOS", "rhel": "RHEL", "rocky": "Rocky"}[value]
		case "VERSION_ID":
			release = releaseNumber.FindString(value)
		}
	}
	if name != "" && release != "" {
		return name + " " + release
	}
	return ""
}

func systemRelease() string {
	if file, err := os.Open("/etc/os-release"); err == nil {
		raw, err := io.ReadAll(io.LimitReader(file, 16<<10))
		_ = file.Close()
		if name := distributionRelease(raw); err == nil && name != "" {
			return name
		}
	}
	var sys unix.Utsname
	if unix.Uname(&sys) == nil {
		if v := releaseNumber.Find(bytes.TrimRight(sys.Release[:], "\x00")); len(v) > 0 {
			return "Linux " + string(v)
		}
	}
	return "Linux"
}
