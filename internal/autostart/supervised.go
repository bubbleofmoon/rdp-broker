package autostart

import (
	"context"
	"encoding/xml"
	"strconv"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// SupervisesDefaultLink checks that the live PID belongs to an enabled
// user registration that will reload our client.link. A matching file
// name alone cannot authorize a restart of a manually launched client.
func (m *Manager) SupervisesDefaultLink(ctx context.Context, pid int) bool {
	if pid <= 0 {
		return false
	}
	status, err := m.backend.status(ctx)
	if err != nil || !status.Enabled {
		return false
	}
	exe, err := m.resolveExecPath()
	if err != nil {
		return false
	}
	link, err := m.DefaultLinkFilePath()
	if err != nil {
		return false
	}
	raw, err := securefile.ReadOwnerOnlyFile(status.ConfigPath, 64<<10)
	if err != nil {
		return false
	}
	wantPID := strconv.Itoa(pid)
	switch b := m.backend.(type) {
	case *systemdBackend:
		first := []string{exe, "-daemon", "-link-file", link, "-socks"}
		for i, arg := range first {
			first[i] = systemdQuote(arg)
		}
		unit := string(raw)
		if !strings.Contains(unit, "\nExecStart="+strings.Join(first, " ")+" ") ||
			!strings.Contains(unit, "\nRestart=on-failure\n") {
			return false
		}
		result := b.cfg.runner.Run(ctx, "systemctl", "--user", "show", "--property=MainPID", "--value", LinuxUnitName)
		return result.Err == nil && result.ExitCode == 0 && strings.TrimSpace(string(result.Output)) == wantPID
	case *launchdBackend:
		var job struct {
			Args []string `xml:"dict>array>string"`
		}
		if xml.Unmarshal(raw, &job) != nil || len(job.Args) < 4 || job.Args[0] != exe || job.Args[3] != link {
			return false
		}
		result := b.cfg.runner.Run(ctx, "launchctl", "print", b.launchdDomainTarget())
		if result.Err != nil || result.ExitCode != 0 {
			return false
		}
		for line := range strings.SplitSeq(string(result.Output), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
				return value == wantPID
			}
		}
	}
	return false
}
