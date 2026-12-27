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
	for _, scenario := range []string{"released", "exclusive", "delete-access", "restarted", "replaced", "staging-changed", "unavailable", "held"} {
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
			access, share := uint32(windows.GENERIC_READ), uint32(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
			if scenario == "exclusive" {
				share = 0
			}
			if scenario == "delete-access" {
				access |= windows.DELETE
			}
			h, err := windows.CreateFile(name, access, share,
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
			swap, err := prepareServiceSwap(stage, target)
			if err != nil {
				t.Fatal(err)
			}
			canRestart, err := swap.replaceStoppedImage(func() (svc.Status, error) {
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
			released := scenario == "released" || scenario == "exclusive" || scenario == "delete-access"
			if canRestart != (released || scenario == "held") {
				t.Fatalf("unsafe restart decision for %s", scenario)
			}
			want := "existing"
			switch scenario {
			case "released", "exclusive", "delete-access":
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
			if (scenario == "replaced" || scenario == "staging-changed") && !errors.Is(err, securefile.ErrFileIdentityChanged) {
				t.Fatalf("lost the file identity error: %v", err)
			}
			if (err == nil) != released || readErr != nil || string(got) != want {
				t.Fatalf("unsafe service image after %s: %v, %v", scenario, err, readErr)
			}
		})
	}
}
