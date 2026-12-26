//go:build ignore

// Exercise the shipped Windows command with real console handles. Install
// and service operations require an isolated GitHub-hosted test account.
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	// A ConPTY child needs CONIN$ and CONOUT$ explicitly when its parent
	// is a headless runner. Route only the console, never application logs.
	if len(os.Args) > 2 && os.Args[1] == "--child" {
		in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
		must(err)
		out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
		must(err)
		cmd := exec.Command(os.Args[2], os.Args[3:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, out
		if cmd.Run() != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 3 || len(os.Args) > 4 {
		panic("expected test executable, screen marker and optional scenario")
	}
	app, err := filepath.Abs(os.Args[1])
	must(err)
	args := []string{"--child", app}
	var steps []consoleStep
	if len(os.Args) == 4 {
		switch os.Args[3] {
		case "setup":
			args = append(args, "setup")
		case "sync-service", "sync-stopped", "install", "once", "cancel":
			if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("RDP_BROKER_TEST_SERVICE") != "1" {
				panic("requires the disposable hosted Windows fixture")
			}
			switch os.Args[3] {
			case "sync-service":
				steps = []consoleStep{{"Client (v0.6.4)", "u"}, {"Sync service v0.6.4 to local v0.7.4", "y"}}
			case "sync-stopped":
				args = append(args, "update")
				steps = []consoleStep{{"Sync Windows service v0.6.4", "y\r"}}
			case "install":
				steps = []consoleStep{{"Install and open", "i"}}
			case "once":
				steps = []consoleStep{{"Run once", "o"}}
			case "cancel":
				steps = []consoleStep{{"Install and open", "\x1b"}}
				os.Args[2] = ""
			}
		default:
			panic("unknown console scenario")
		}
	}
	for _, key := range []string{"RDP_BROKER_LINK", "RDP_BROKER_PSK", "RDP_BROKER_ADMIN_TOKEN"} {
		must(os.Unsetenv(key))
	}
	must(os.Setenv("TERM", "xterm-256color"))
	must(os.Setenv("COLORFGBG", "15;0"))
	if err := runConsole(args, steps, os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type consoleStep struct{ wait, input string }

func runConsole(args []string, steps []consoleStep, marker string) error {
	in, keys, err := os.Pipe()
	must(err)
	defer keys.Close()
	output, out, err := os.Pipe()
	must(err)
	defer output.Close()
	var console windows.Handle
	must(windows.CreatePseudoConsole(windows.Coord{X: 110, Y: 34}, windows.Handle(in.Fd()), windows.Handle(out.Fd()), 0, &console))
	defer windows.ClosePseudoConsole(console)
	defer in.Close()
	defer out.Close()
	seen := make(chan struct{})
	go func() {
		var screen string
		strip := regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")
		buf := make([]byte, 16384)
		for {
			n, err := output.Read(buf)
			if err != nil {
				return
			}
			chunk := string(buf[:n])
			if strings.Contains(chunk, "\x1b]11;?") {
				_, _ = keys.WriteString("\x1b]11;rgb:0000/0000/0000\x1b\\")
			}
			if strings.Contains(chunk, "\x1b[6n") {
				_, _ = keys.WriteString("\x1b[1;1R")
			}
			screen += chunk
			plain := strip.ReplaceAllString(screen, "")
			if len(steps) > 0 {
				if strings.Contains(plain, steps[0].wait) {
					fmt.Println("Verified dashboard step", steps[0].wait)
					_, _ = keys.WriteString(steps[0].input)
					steps, screen = steps[1:], ""
				}
			}
			if len(steps) == 0 && (marker == "" || strings.Contains(plain, marker)) {
				close(seen)
				_, _ = io.Copy(io.Discard, output)
				return
			}
			if len(screen) > 64000 {
				screen = screen[len(screen)-32000:]
			}
		}
	}()
	attr, err := windows.NewProcThreadAttributeList(1)
	must(err)
	defer attr.Delete()
	// ConPTY expects the opaque handle itself. The x/sys Update helper
	// retains a Go pointer, which is inappropriate for a Windows handle.
	update := windows.NewLazySystemDLL("kernel32.dll").NewProc("UpdateProcThreadAttribute")
	ok, _, err := update.Call(uintptr(unsafe.Pointer(attr.List())), 0,
		windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(console), unsafe.Sizeof(console), 0, 0)
	if ok == 0 {
		return err
	}
	startup := windows.StartupInfoEx{StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{}))}, ProcThreadAttributeList: attr.List()}
	// Resolve the helper before starting it in its own console.
	helper, err := os.Executable()
	must(err)
	helper, err = filepath.EvalSymlinks(helper)
	must(err)
	exe, err := windows.UTF16PtrFromString(helper)
	must(err)
	cmd, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{helper}, args...)))
	must(err)
	var child windows.ProcessInformation
	must(windows.CreateProcess(exe, cmd, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, nil, &startup.StartupInfo, &child))
	defer windows.CloseHandle(child.Process)
	defer windows.CloseHandle(child.Thread)
	select {
	case <-seen:
	case <-time.After(90 * time.Second):
		return fmt.Errorf("did not see %q on the Windows dashboard", marker)
	}
	if marker != "" && args[len(args)-1] != "update" {
		if _, err = keys.WriteString("q"); err != nil {
			return err
		}
	}
	state, err := windows.WaitForSingleObject(child.Process, 10000)
	if err != nil || state != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("command did not exit")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(child.Process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("dashboard exited with %d", code)
	}
	fmt.Println("Verified dashboard screen:", marker)
	return nil
}
