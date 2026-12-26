package winservice

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Exercise a real Windows sharing conflict without changing the machine
// service. Release the handle on the next SCM check, without a timer.
func TestStoppedImageContention(t *testing.T) {
	for _, scenario := range []string{"released", "restarted", "replaced", "staging-changed", "unavailable", "held"} {
		t.Run(scenario, func(t *testing.T) {
			dir := testutil.ExecutableDir(t)
			target := filepath.Join(dir, "rdp-broker.exe")
			stage := filepath.Join(dir, "candidate.tmp")
			write := func(name, content string) {
				t.Helper()
				if err := securefile.WriteOwnerOnlyFile(name, []byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			write(target, "existing")
			write(stage, "verified")
			name, err := windows.UTF16PtrFromString(target)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
				nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if h != windows.InvalidHandle {
					_ = windows.CloseHandle(h)
				}
			}()
			checks := 0
			unavailable := errors.New("SCM unavailable")
			canRestart, err := replaceStoppedImage(stage, target, func() (svc.Status, error) {
				checks++
				if checks == 2 && scenario != "held" {
					if err := windows.CloseHandle(h); err != nil {
						t.Fatal(err)
					}
					h = windows.InvalidHandle
					switch scenario {
					case "restarted":
						return svc.Status{State: svc.Running}, nil
					case "replaced":
						write(target, "independent update")
					case "staging-changed":
						write(stage, "different image")
					case "unavailable":
						return svc.Status{}, unavailable
					}
				}
				return svc.Status{State: svc.Stopped}, nil
			})
			if checks < 2 || checks > 12 {
				t.Fatalf("expected bounded retry with SCM recheck, got %d checks, err=%v", checks, err)
			}
			if canRestart != (scenario == "released" || scenario == "held") {
				t.Fatalf("unsafe restart decision for %s", scenario)
			}
			want := "existing"
			switch scenario {
			case "released":
				want = "verified"
			case "replaced":
				want = "independent update"
			case "unavailable":
				if !errors.Is(err, unavailable) {
					t.Fatalf("lost the service status error: %v", err)
				}
			case "held":
				if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
					t.Fatalf("lost original Windows error: %v", err)
				}
			}
			got, readErr := os.ReadFile(target)
			if (err == nil) != (scenario == "released") || readErr != nil || string(got) != want {
				t.Fatalf("unsafe service image after %s: %v, %v", scenario, err, readErr)
			}
		})
	}
}
