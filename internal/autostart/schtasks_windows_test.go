//go:build windows

package autostart

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"golang.org/x/sys/windows"
)

const testWindowsSampleLink = "rdpbroker://secretpsk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeTestExecutableInternal(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func cleanupTestTask(tb testing.TB, schtasksExe, taskName string) {
	tb.Helper()
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		delOut, delErr := exec.CommandContext(ctx, schtasksExe, "/Delete", "/TN", taskName, "/F").CombinedOutput()
		if delErr == nil {
			return
		}
		listOut, listErr := exec.CommandContext(ctx, schtasksExe, "/Query", "/FO", "CSV", "/NH").CombinedOutput()
		if listErr != nil {
			tb.Errorf("cleanup temporary task %s: delete failed (%v: %s) and task enumeration failed (%v: %s)",
				taskName, delErr, strings.TrimSpace(decodeSchtasksOutput(delOut)), listErr, strings.TrimSpace(decodeSchtasksOutput(listOut)))
			return
		}
		wantName := `\` + taskName
		r := csv.NewReader(strings.NewReader(decodeSchtasksOutput(listOut)))
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				tb.Errorf("cleanup temporary task %s: parse task enumeration CSV after delete error (%v): %v", taskName, delErr, err)
				return
			}
			if len(rec) > 0 && strings.EqualFold(strings.TrimSpace(rec[0]), wantName) {
				tb.Errorf("cleanup temporary task %s: task still registered after delete error (%v: %s)",
					taskName, delErr, strings.TrimSpace(decodeSchtasksOutput(delOut)))
				return
			}
		}
	})
}

func TestWindowsTaskRegistration(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		t.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to exercise Task Scheduler")
	}
	dir := testutil.ExecutableDir(t)
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	taskName := "rdp-broker-xml-test-" + rand.Text()
	schtasksExe := filepath.Join(systemDir, "schtasks.exe")
	cleanupTestTask(t, schtasksExe, taskName)

	writeTestExecutableInternal(t, filepath.Join(dir, "临时 文件", "rdp-broker-background.exe"))
	exe := writeTestExecutableInternal(t, filepath.Join(dir, "临时 文件", "rdp-broker.exe"))

	manager := New(Options{
		ExecPath:  exe,
		ConfigDir: dir,
	})
	backend := manager.backend.(*schtasksBackend)
	backend.taskNameOverride = taskName

	if _, err := manager.Enable(t.Context(), Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if status, err := manager.Status(t.Context()); err != nil || !status.Enabled {
		t.Fatalf("scheduled task is not enabled: %+v %v", status, err)
	}
	loginTask, err := manager.LoginTask(t.Context())
	if err != nil || loginTask == nil {
		t.Fatalf("cannot recognize the scheduler's exported registration: %v", err)
	}
	running, err := loginTask.Running(t.Context())
	if err != nil || running {
		t.Fatalf("inert task Running() = %v, %v; want false, nil", running, err)
	}
	if st, err := manager.Disable(t.Context()); err != nil || st.Enabled {
		t.Fatalf("Disable temporary task: st=%+v err=%v", st, err)
	}
	if st, err := manager.Status(t.Context()); err != nil || st.Enabled {
		t.Fatalf("Status after Disable: st=%+v err=%v", st, err)
	}
}
