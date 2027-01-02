package tui

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestTUIDoesNotDependOnUpdaterOrReleaseVerify(t *testing.T) {
	t.Parallel()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not in PATH")
	}
	forbidden := []string{
		"github.com/bubbleofmoon/rdp-broker/internal/updater",
		"github.com/bubbleofmoon/rdp-broker/internal/releaseverify",
	}
	for _, target := range []struct {
		goos   string
		goarch string
	}{
		{goos: "windows", goarch: "amd64"},
		{goos: "darwin", goarch: "arm64"},
		{goos: "linux", goarch: "amd64"},
	} {
		t.Run(target.goos+"_"+target.goarch, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command(goBin, "list", "-deps", ".")
			cmd.Env = append(os.Environ(),
				"GOOS="+target.goos,
				"GOARCH="+target.goarch,
				"CGO_ENABLED=0",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go list -deps failed: %v\n%s", err, out)
			}
			for _, dep := range strings.Split(string(out), "\n") {
				dep = strings.TrimSpace(dep)
				for _, bad := range forbidden {
					if dep == bad || strings.HasPrefix(dep, bad+"/") {
						t.Fatalf("internal/tui (%s/%s) transitively depends on forbidden package %s", target.goos, target.goarch, dep)
					}
				}
			}
		})
	}
}
