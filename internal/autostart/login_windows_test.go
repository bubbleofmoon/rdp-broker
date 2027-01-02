package autostart_test

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func TestLoginTaskResumePreservesRegistration(t *testing.T) {
	root := testutil.ExecutableDir(t)
	dir := filepath.Join(root, "临时 Client App")
	exe := writeTestExecutable(t, filepath.Join(dir, "rdp-broker.exe"))
	launcher := writeTestExecutable(t, filepath.Join(dir, "rdp-broker-background.exe"))
	link := filepath.Join(dir, "测试 saved link.txt")
	if err := securefile.WriteOwnerOnlyFile(link, []byte(testSampleLink)); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	escape := func(value string) string {
		t.Helper()
		var b strings.Builder
		if err := xml.EscapeText(&b, []byte(value)); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	args := windows.ComposeCommandLine([]string{"-daemon", "-link-file", link, "-socks", l.Addr().String(), "-pool", "13", "-stream-idle", "2h"})
	command := escape(launcher)
	valid := "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Triggers><LogonTrigger><UserId>" + testTaskSID + "</UserId></LogonTrigger></Triggers><Principals><Principal><UserId>" + testTaskSID + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>" + command + "</Command><Arguments>" + escape(args) + "</Arguments></Exec></Actions></Task>"
	current := valid
	runs := 0
	runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
		if name != "schtasks.exe" || len(args) < 3 || args[1] != "/TN" || args[2] != autostart.WindowsTaskName {
			t.Fatalf("unexpected task command %s %v", name, args)
		}
		switch args[0] {
		case "/Query":
			if len(args) == 4 && args[3] == "/XML" {
				return autostart.CommandResult{Output: []byte(current)}
			}
			t.Fatalf("unexpected /Query args: %v", args)
		case "/Run":
			if len(args) != 3 {
				t.Fatalf("unexpected /Run args: %v", args)
			}
			runs++
			return autostart.CommandResult{}
		default:
			t.Fatalf("resume must not edit or delete the registration: %v", args)
		}
		return autostart.CommandResult{}
	}}
	mgr := autostart.New(autostart.Options{Runner: runner, ExecPath: exe, UID: testTaskSID})
	ctx := context.Background()
	task, err := mgr.LoginTask(ctx)
	if err != nil || task == nil || task.PoolSize != 13 || task.StreamIdle != "2h" || task.Address != l.Addr().String() || task.LinkFile != link {
		t.Fatalf("did not recognize saved task: %v", err)
	}
	withCommand := func(path string) string {
		return strings.Replace(valid, command, escape(path), 1)
	}
	reject := func(t *testing.T, path string) {
		t.Helper()
		current = withCommand(path)
		defer func() { current = valid }()
		if found, err := mgr.LoginTask(ctx); found != nil || !errors.Is(err, autostart.ErrTaskMismatch) {
			t.Fatalf("expected a task mismatch, got %v", err)
		}
	}
	t.Run("native trigger account", func(t *testing.T) {
		u, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		_, account, ok := strings.Cut(u.Username, "\\")
		if !ok || account == "" {
			t.Fatal("expected a qualified Windows account")
		}
		windowsManager := autostart.New(autostart.Options{Runner: runner, ExecPath: exe})
		defer func() { current = valid }()
		// Exported XML can omit the default run level and spell the trigger
		// as DOMAIN\user while retaining the principal SID.
		export := strings.Replace(valid, "<RunLevel>LeastPrivilege</RunLevel>", "", 1)
		for _, tc := range []struct {
			label, trigger, principal string
			match                     bool
		}{
			{"qualified", u.Username, u.Uid, true},
			{"uppercase", strings.ToUpper(u.Username), u.Uid, true},
			{"lowercase", strings.ToLower(u.Username), u.Uid, true},
			{"bare name", account, u.Uid, false},
			{"other domain", "other-" + u.Username, u.Uid, false},
			{"other name", u.Username + "-other", u.Uid, false},
			{"any login", "", u.Uid, false},
			{"foreign principal", u.Username, testTaskSID, false},
			{"named principal", u.Username, u.Username, false},
		} {
			current = strings.Replace(export, testTaskSID, escape(tc.trigger), 1)
			current = strings.Replace(current, testTaskSID, escape(tc.principal), 1)
			got, err := windowsManager.LoginTask(ctx)
			if tc.match {
				if err != nil || got == nil || got.Application != task.Application {
					t.Errorf("%s trigger did not recover the registered app: %v", tc.label, err)
				}
			} else if got != nil || !errors.Is(err, autostart.ErrTaskMismatch) {
				t.Errorf("accepted %s", tc.label)
			}
		}
	})
	t.Run("mixed triggers", func(t *testing.T) {
		defer func() { current = valid }()
		for _, extra := range []string{"<TimeTrigger/>", "<BootTrigger/>", "<LogonTrigger/>"} {
			current = strings.Replace(valid, "</Triggers>", extra+"</Triggers>", 1)
			if got, err := mgr.LoginTask(ctx); got != nil || !errors.Is(err, autostart.ErrTaskMismatch) {
				t.Errorf("accepted extra trigger %s", extra)
			}
		}
	})
	t.Run("8.3 registration", func(t *testing.T) {
		ptr, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]uint16, 32768)
		n, err := windows.GetShortPathName(ptr, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) >= len(buf) {
			t.Fatalf("short path: %v", err)
		}
		shortDir := windows.UTF16ToString(buf[:n])
		if strings.EqualFold(shortDir, dir) {
			t.Skip("no 8.3 alias on this volume")
		}
		current = withCommand(filepath.Join(shortDir, filepath.Base(launcher)))
		defer func() { current = valid }()
		same, err := mgr.LoginTask(ctx)
		if err != nil || same == nil || same.Application != task.Application {
			t.Fatalf("8.3 registration did not match: %v", err)
		}
	})
	t.Run("other installation", func(t *testing.T) {
		reject(t, writeTestExecutable(t, filepath.Join(root, "Other App", filepath.Base(launcher))))
	})
	t.Run("directory instead of executable", func(t *testing.T) {
		reject(t, dir)
	})
	t.Run("junction to installation", func(t *testing.T) {
		makeJunction := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", "linked", filepath.Base(dir))
		makeJunction.Dir = root
		if err := makeJunction.Run(); err != nil {
			t.Fatalf("create test junction: %v", err)
		}
		reject(t, filepath.Join(root, "linked", filepath.Base(launcher)))
		reject(t, filepath.Join(root, "linked"))
	})
	t.Run("symlink to launcher", func(t *testing.T) {
		alias := filepath.Join(dir, "linked.exe")
		if err := os.Symlink(launcher, alias); errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skip("this Windows account cannot create symlinks")
		} else if err != nil {
			t.Fatal(err)
		}
		reject(t, alias)
	})
	if err := task.Start(ctx); err == nil || runs != 0 {
		t.Fatal("ran a task on a busy port")
	}
	l.Close()
	current = strings.Replace(valid, "<Enabled>true", "<Enabled>false", 1)
	if task, err := mgr.LoginTask(ctx); task != nil || !errors.Is(err, autostart.ErrTaskDisabled) {
		t.Fatal("disabled task must have a distinct result")
	}
	current = strings.Replace(current, testTaskSID, "S-1-5-18", 1)
	if task, err := mgr.LoginTask(ctx); task != nil || !errors.Is(err, autostart.ErrTaskMismatch) {
		t.Fatal("foreign owner takes precedence over disabled state")
	}
	for _, change := range [][2]string{{testTaskSID, "S-1-5-18"}, {"LeastPrivilege", "HighestAvailable"}, {"true", "false"}, {"rdp-broker-background.exe", "different.exe"}, {"-pool", "-unknown"}, {"</Actions>", "<Exec/></Actions>"}, {"-daemon", "-update"}, {"127.0.0.1", "192.0.2.3"}} {
		current = strings.Replace(valid, change[0], change[1], 1)
		if t2, err := mgr.LoginTask(ctx); t2 != nil || err == nil {
			t.Fatalf("treated a foreign or disabled registration as runnable or absent: %q", change[0])
		}
		if err := task.Start(ctx); err == nil || runs != 0 {
			t.Fatal("ran changed registration")
		}
	}
	current = strings.Replace(valid, "-pool 13", "-pool 9", 1)
	if err := task.Start(ctx); err == nil || runs != 0 {
		t.Fatal("ran updated registration without rechecking")
	}
	current = valid
	if err := task.Start(ctx); err != nil || runs != 1 {
		t.Fatalf("wanted one run, got %d %v", runs, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if current, err := mgr.LoginTask(ctx); current != nil || !errors.Is(err, autostart.ErrLinkRequired) {
		t.Fatalf("missing file must preserve ErrLinkRequired before restart: %v", err)
	}
	if err := task.Start(ctx); err == nil || !errors.Is(err, autostart.ErrLinkRequired) || runs != 1 {
		t.Fatal("ran with a missing link")
	}
}

func TestLoginTaskDistinguishesAbsenceFromFailedLookup(t *testing.T) {
	cases := []struct {
		label      string
		res        autostart.CommandResult
		wantAbsent bool
	}{
		{
			label:      "not_found",
			res:        autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified."), Err: errors.New("exit status 1")},
			wantAbsent: true,
		},
		{
			label: "access_denied",
			res:   autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: Access is denied."), Err: errors.New("exit status 1")},
		},
		{
			label: "literal_missing_stdout",
			res:   autostart.CommandResult{Output: []byte("missing")},
		},
		{
			label: "state_running_stdout",
			res:   autostart.CommandResult{Output: []byte("4")},
		},
		{
			label: "state_disabled_stdout",
			res:   autostart.CommandResult{Output: []byte("1")},
		},
		{
			label: "empty_stdout",
			res:   autostart.CommandResult{Output: []byte("")},
		},
		{
			label: "incomplete_xml",
			res:   autostart.CommandResult{Output: []byte("<incomplete")},
		},
		{
			label: "oversized_xml",
			res:   autostart.CommandResult{Output: []byte("<Task>" + strings.Repeat("a", 300<<10) + "</Task>")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
				if name != "schtasks.exe" || len(args) != 4 || args[0] != "/Query" || args[3] != "/XML" {
					t.Fatalf("unexpected lookup command %s %v", name, args)
				}
				return tc.res
			}}
			mgr := autostart.New(autostart.Options{Runner: runner})
			task, err := mgr.LoginTask(t.Context())
			if task != nil || (err == nil) != tc.wantAbsent {
				t.Errorf("ambiguous task state %s: task=%v err=%v", tc.label, task, err)
			}
		})
	}
}
