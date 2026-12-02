package adminapi

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRuntimeStateHelperProcess is a helper subprocess used by
// TestRuntimeStateSingleInstanceGuardAndStaleCleanup to obtain a real live PID
// that exits cleanly on request.
func TestRuntimeStateHelperProcess(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_HELPER") != "1" {
		return
	}
	// Block until stdin closes or timeout expires.
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	os.Exit(0)
}

// TestAcquireRuntimeStateRaceHelper is a subprocess helper used by
// TestAcquireRuntimeStateConcurrentProcesses to race AcquireRuntimeState across
// real OS processes.
func TestAcquireRuntimeStateRaceHelper(t *testing.T) {
	if os.Getenv("RDP_BROKER_LEASE_HELPER") != "1" {
		return
	}
	statePath := os.Getenv("RDP_BROKER_LEASE_PATH")
	adminAddr := os.Getenv("RDP_BROKER_LEASE_ADDR")
	hold := os.Getenv("RDP_BROKER_LEASE_HOLD") == "1"

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: adminAddr,
		Token:     "race-helper-token-" + adminAddr,
	})
	if errors.Is(err, ErrAlreadyRunning) {
		_, _ = os.Stdout.WriteString("CONFLICT\n")
		os.Exit(2)
	}
	if err != nil {
		_, _ = os.Stderr.WriteString("ERR: " + err.Error() + "\n")
		os.Exit(3)
	}
	_, _ = os.Stdout.WriteString("ACQUIRED\n")
	if hold {
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
	}
	if rerr := lease.Release(); rerr != nil {
		_, _ = os.Stderr.WriteString("RELEASE_ERR: " + rerr.Error() + "\n")
		os.Exit(4)
	}
	os.Exit(0)
}

func startHelperProcess(t *testing.T) (*exec.Cmd, func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeStateHelperProcess$")
	cmd.Env = append(os.Environ(), "RDP_BROKER_TEST_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	done := false
	stop := func() {
		if done {
			return
		}
		done = true
		_ = stdin.Close()
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	return cmd, stop
}

func TestDefaultStatePath(t *testing.T) {
	tmpCfg := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("APPDATA", tmpCfg)
	case "darwin":
		t.Setenv("HOME", tmpCfg)
	default:
		t.Setenv("XDG_CONFIG_HOME", tmpCfg)
	}

	got, err := DefaultStatePath(ServerStateFile)
	if err != nil {
		t.Fatalf("DefaultStatePath: %v", err)
	}
	wantSuffix := filepath.Join("rdp-broker", ServerStateFile)
	if !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf("DefaultStatePath = %q, want suffix %q", got, wantSuffix)
	}
}

func TestAcquireReadReleaseRuntimeStatePermissionsAndZeroSecrets(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "nested-state-dir")
	statePath := filepath.Join(dir, ServerStateFile)

	want := RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: "127.0.0.1:19090",
		Token:     "0123456789abcdef0123456789abcdef",
		StartedAt: time.Now().UTC().Truncate(time.Millisecond),
	}
	lease, err := AcquireRuntimeState(statePath, want)
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("Stat dir: %v", err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("state dir perm = %#o, want 0700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(statePath)
		if err != nil {
			t.Fatalf("Stat file: %v", err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("state file perm = %#o, want 0600", fileInfo.Mode().Perm())
		}
		lockInfo, err := os.Stat(statePath + ".lock")
		if err != nil {
			t.Fatalf("Stat lock file: %v", err)
		}
		if lockInfo.Mode().Perm() != 0o600 {
			t.Fatalf("lock file perm = %#o, want 0600", lockInfo.Mode().Perm())
		}
	}

	rawBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rawBytes, &rawMap); err != nil {
		t.Fatalf("Unmarshal raw JSON: %v", err)
	}
	for _, forbidden := range []string{"psk", "PSK", "link", "connection_link", "socks_addr"} {
		if _, ok := rawMap[forbidden]; ok {
			t.Fatalf("unexpected field %q in runtime state JSON: %s", forbidden, rawBytes)
		}
	}

	got, err := ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState: %v", err)
	}
	if got.PID != want.PID || got.AdminAddr != want.AdminAddr || got.Token != want.Token || !got.StartedAt.Equal(want.StartedAt) {
		t.Fatalf("ReadRuntimeState = %+v, want %+v", got, want)
	}

	// Second AcquireRuntimeState while lease is held must fail with ErrAlreadyRunning.
	if _, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: "127.0.0.1:19091",
		Token:     "other-token",
	}); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("AcquireRuntimeState while held = %v, want ErrAlreadyRunning", err)
	}

	// Release removes both state file and lock file and is idempotent.
	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release: %v", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file still exists after Release: err=%v", err)
	}
	if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Release: err=%v", err)
	}
	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release idempotent: %v", err)
	}

	// Safe RemoveRuntimeState ignores mismatched PID/token and removes matching stale file.
	if err := os.WriteFile(statePath, rawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRuntimeState(statePath, want.PID+1, want.Token); err != nil {
		t.Fatalf("RemoveRuntimeState wrong PID: %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file removed despite wrong PID: %v", err)
	}
	if err := RemoveRuntimeState(statePath, want.PID, "wrong-token"); err != nil {
		t.Fatalf("RemoveRuntimeState wrong token: %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file removed despite wrong token: %v", err)
	}
	if err := RemoveRuntimeState(statePath, want.PID, want.Token); err != nil {
		t.Fatalf("RemoveRuntimeState matching: %v", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file still exists after RemoveRuntimeState: err=%v", err)
	}
	if err := RemoveRuntimeState(statePath, want.PID, want.Token); err != nil {
		t.Fatalf("RemoveRuntimeState idempotent: %v", err)
	}
}

func TestAcquireRuntimeStateReplacesStaleFileAfterCrash(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	cmd, stop := startHelperProcess(t)
	livePID := cmd.Process.Pid

	// Simulate a stale state file left behind without an active lock (e.g. crash
	// followed by OS PID reuse). Because the OS lock is unheld, AcquireRuntimeState
	// must succeed and overwrite the stale file.
	staleBytes, err := json.Marshal(RuntimeState{
		PID:       livePID,
		AdminAddr: "127.0.0.1:19091",
		Token:     "stale-token",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, staleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	stop()

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: "127.0.0.1:19093",
		Token:     "replacement-token",
		SOCKSAddr: "127.0.0.1:1080",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState with stale file: %v", err)
	}
	defer func() { _ = lease.Release() }()

	got, err := ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState after replacement: %v", err)
	}
	if got.PID != os.Getpid() || got.Token != "replacement-token" || got.SOCKSAddr != "127.0.0.1:1080" {
		t.Fatalf("unexpected replaced state: %+v", got)
	}
}

func TestAcquireRuntimeStateConcurrentProcesses(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "concurrent", ServerStateFile)

	type childProc struct {
		cmd    *exec.Cmd
		stdin  interface{ Close() error }
		stdout chan string
		stderr *strings.Builder
		addr   string
	}

	launch := func(addr string, hold bool) *childProc {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAcquireRuntimeStateRaceHelper$")
		holdVal := "0"
		if hold {
			holdVal = "1"
		}
		cmd.Env = append(os.Environ(),
			"RDP_BROKER_LEASE_HELPER=1",
			"RDP_BROKER_LEASE_PATH="+statePath,
			"RDP_BROKER_LEASE_ADDR="+addr,
			"RDP_BROKER_LEASE_HOLD="+holdVal,
		)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		var errBuf strings.Builder
		cmd.Stderr = &errBuf
		outCh := make(chan string, 1)
		cp := &childProc{cmd: cmd, stdin: stdin, stdout: outCh, stderr: &errBuf, addr: addr}
		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "ACQUIRED" || line == "CONFLICT" {
					outCh <- line
					return
				}
			}
			outCh <- ""
		}()
		t.Cleanup(func() {
			_ = stdin.Close()
			if cmd.Process != nil && cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		})
		return cp
	}

	// Start two helper processes racing on the exact same state file.
	var startWG sync.WaitGroup
	startWG.Add(2)
	procs := make([]*childProc, 2)
	addrs := []string{"127.0.0.1:19101", "127.0.0.1:19102"}
	for i := 0; i < 2; i++ {
		i := i
		go func() {
			defer startWG.Done()
			procs[i] = launch(addrs[i], true)
		}()
	}
	startWG.Wait()

	var winner, loser *childProc
	for _, p := range procs {
		var status string
		select {
		case status = <-p.stdout:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for helper output (stderr=%s)", p.stderr.String())
		}
		switch status {
		case "ACQUIRED":
			if winner != nil {
				t.Fatalf("multiple winners acquired lease concurrently!")
			}
			winner = p
		case "CONFLICT":
			if loser != nil {
				t.Fatalf("both processes got conflict!")
			}
			loser = p
		default:
			t.Fatalf("unexpected helper status %q (stderr=%s)", status, p.stderr.String())
		}
	}
	if winner == nil || loser == nil {
		t.Fatalf("expected 1 winner and 1 loser, got winner=%v loser=%v", winner, loser)
	}

	// Loser must exit with code 2 (ErrAlreadyRunning).
	_ = loser.stdin.Close()
	if err := loser.cmd.Wait(); err == nil {
		t.Fatal("expected loser exit code 2, got 0")
	} else if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
		t.Fatalf("loser exit err = %v (stderr=%s), want exit code 2", err, loser.stderr.String())
	}

	// State file must belong to winner.
	st, err := ReadRuntimeState(statePath)
	if err != nil {
		t.Fatalf("ReadRuntimeState during winner hold: %v", err)
	}
	if st.PID != winner.cmd.Process.Pid || st.AdminAddr != winner.addr {
		t.Fatalf("state = %+v, want PID=%d AdminAddr=%s", st, winner.cmd.Process.Pid, winner.addr)
	}

	// Release winner and wait for clean exit.
	_ = winner.stdin.Close()
	if err := winner.cmd.Wait(); err != nil {
		t.Fatalf("winner exit err = %v (stderr=%s)", err, winner.stderr.String())
	}

	// Third process must now acquire cleanly.
	third := launch("127.0.0.1:19103", false)
	select {
	case status := <-third.stdout:
		if status != "ACQUIRED" {
			t.Fatalf("third process status = %q (stderr=%s), want ACQUIRED", status, third.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for third helper")
	}
	if err := third.cmd.Wait(); err != nil {
		t.Fatalf("third exit err = %v (stderr=%s)", err, third.stderr.String())
	}
}

func TestAcquireFileLockContentionAndRelease(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(t.TempDir(), "target.update.lock")
	lock, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}

	if _, err := AcquireFileLock(lockPath); !errors.Is(err, ErrLockContention) {
		_ = lock.Release()
		t.Fatalf("second AcquireFileLock = %v, want ErrLockContention", err)
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("lock.Release: %v", err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Release: %v", err)
	}
	// Idempotent Release.
	if err := lock.Release(); err != nil {
		t.Fatalf("idempotent lock.Release: %v", err)
	}

	lock2, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after Release: %v", err)
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("lock2.Release: %v", err)
	}
}

func TestRemoveRuntimeStateSerializedUnderFileLock(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "lock-remove", ClientStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: "127.0.0.1:19201",
		Token:     "live-owner-token",
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Even if caller passes matching PID & token, RemoveRuntimeState must NOT
	// delete statePath while a live process holds <path>.lock.
	if err := RemoveRuntimeState(statePath, os.Getpid(), "live-owner-token"); err != nil {
		t.Fatalf("RemoveRuntimeState during live lease: %v", err)
	}
	if _, err := ReadRuntimeState(statePath); err != nil {
		t.Fatalf("statePath was removed despite active file lock: %v", err)
	}

	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release: %v", err)
	}

	// Write an unheld stale state file and verify RemoveRuntimeState removes it cleanly.
	staleBytes, err := json.Marshal(RuntimeState{
		PID:       424242,
		AdminAddr: "127.0.0.1:19202",
		Token:     "stale-token",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, staleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Mismatched PID must leave file intact.
	if err := RemoveRuntimeState(statePath, 111111, "stale-token"); err != nil {
		t.Fatalf("RemoveRuntimeState mismatched PID: %v", err)
	}
	if _, err := ReadRuntimeState(statePath); err != nil {
		t.Fatalf("statePath removed on mismatched PID: %v", err)
	}
	// Matching PID + token removes stale file and cleans up lock file.
	if err := RemoveRuntimeState(statePath, 424242, "stale-token"); err != nil {
		t.Fatalf("RemoveRuntimeState matching stale: %v", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected statePath removed, stat err = %v", err)
	}
	if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lock file cleaned up, stat err = %v", err)
	}
}

func TestAcquireRuntimeStatePreservesSafeExistingDirAndRejectsUnsafe(t *testing.T) {
	t.Parallel()

	t.Run("preserves_safe_existing_dir_even_named_rdp_broker", func(t *testing.T) {
		safeDir := filepath.Join(t.TempDir(), "rdp-broker")
		if err := os.MkdirAll(safeDir, 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(safeDir, 0o750); err != nil {
				t.Fatalf("Chmod(0750): %v", err)
			}
		}

		statePath := filepath.Join(safeDir, ServerStateFile)
		lease, err := AcquireRuntimeState(statePath, RuntimeState{
			AdminAddr: "127.0.0.1:19210",
			Token:     "safe-existing-dir-token",
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState(safe existing dir): %v", err)
		}
		defer func() { _ = lease.Release() }()

		if runtime.GOOS != "windows" {
			dirInfo, err := os.Stat(safeDir)
			if err != nil {
				t.Fatalf("Stat dir: %v", err)
			}
			if dirInfo.Mode().Perm() != 0o750 {
				t.Fatalf("existing dir perm mutated to %#o, want preserved 0750", dirInfo.Mode().Perm())
			}
			fileInfo, err := os.Stat(statePath)
			if err != nil {
				t.Fatalf("Stat statePath: %v", err)
			}
			if fileInfo.Mode().Perm() != 0o600 {
				t.Fatalf("state file perm = %#o, want 0600", fileInfo.Mode().Perm())
			}
		}
	})

	t.Run("rejects_file_and_symlink_parent", func(t *testing.T) {
		base := t.TempDir()
		notADir := filepath.Join(base, "not-a-dir")
		if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := AcquireRuntimeState(filepath.Join(notADir, ServerStateFile), RuntimeState{
			AdminAddr: "127.0.0.1:19211",
			Token:     "tok",
		}); err == nil {
			t.Fatal("expected AcquireRuntimeState with non-directory parent to fail")
		}

		realTarget := filepath.Join(base, "real-dir")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(base, "link-dir")
		if err := os.Symlink(realTarget, linkDir); err == nil {
			if _, err := AcquireRuntimeState(filepath.Join(linkDir, ServerStateFile), RuntimeState{
				AdminAddr: "127.0.0.1:19212",
				Token:     "tok",
			}); err == nil {
				t.Fatal("expected AcquireRuntimeState with symlink parent dir to fail")
			}
			// Ancestor symlink (non-leaf) must also be rejected without creating nested subdirs.
			nestedUnderLink := filepath.Join(linkDir, "nested-under-link")
			if _, err := AcquireRuntimeState(filepath.Join(nestedUnderLink, ServerStateFile), RuntimeState{
				AdminAddr: "127.0.0.1:19215",
				Token:     "tok",
			}); err == nil {
				t.Fatal("expected AcquireRuntimeState with symlink ancestor dir to fail")
			}
			if _, statErr := os.Lstat(nestedUnderLink); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("symlink ancestor allowed creating nested dir %q (err=%v)", nestedUnderLink, statErr)
			}
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("posix_rejects_unsafe_ancestor_dir_without_mutating_or_creating_child", func(t *testing.T) {
			unsafeAncestor := filepath.Join(t.TempDir(), "unsafe-ancestor")
			if err := os.MkdirAll(unsafeAncestor, 0o775); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unsafeAncestor, 0o775); err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(unsafeAncestor)
			if err != nil {
				t.Fatal(err)
			}
			if infoBefore.Mode().Perm() != 0o775 {
				t.Skipf("umask/fs prevented setting 0775 (got %#o)", infoBefore.Mode().Perm())
			}

			childDir := filepath.Join(unsafeAncestor, "child-state-dir")
			if _, err := AcquireRuntimeState(filepath.Join(childDir, ServerStateFile), RuntimeState{
				AdminAddr: "127.0.0.1:19216",
				Token:     "tok",
			}); err == nil {
				t.Fatal("expected AcquireRuntimeState under unsafe 0775 ancestor to fail")
			}
			if _, statErr := os.Lstat(childDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("unsafe ancestor allowed creating child dir %q (err=%v)", childDir, statErr)
			}
			infoAfter, err := os.Stat(unsafeAncestor)
			if err != nil {
				t.Fatal(err)
			}
			if infoAfter.Mode().Perm() != 0o775 {
				t.Fatalf("unsafe ancestor perm mutated from 0775 to %#o", infoAfter.Mode().Perm())
			}
		})
	}

	if runtime.GOOS != "windows" {
		t.Run("posix_rejects_unsafe_writable_dir_without_chmod_and_allows_sticky", func(t *testing.T) {
			for _, unsafePerm := range []os.FileMode{0o775, 0o777} {
				unsafeDir := filepath.Join(t.TempDir(), "unsafe-dir")
				if err := os.MkdirAll(unsafeDir, unsafePerm); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(unsafeDir, unsafePerm); err != nil {
					t.Fatal(err)
				}
				infoBefore, err := os.Stat(unsafeDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoBefore.Mode().Perm() != unsafePerm {
					t.Skipf("umask/fs prevented setting %#o (got %#o)", unsafePerm, infoBefore.Mode().Perm())
				}

				if _, err := AcquireRuntimeState(filepath.Join(unsafeDir, ServerStateFile), RuntimeState{
					AdminAddr: "127.0.0.1:19213",
					Token:     "tok",
				}); err == nil {
					t.Fatalf("expected AcquireRuntimeState on unsafe %#o dir to fail", unsafePerm)
				}
				infoAfter, err := os.Stat(unsafeDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoAfter.Mode().Perm() != unsafePerm {
					t.Fatalf("unsafe dir perm mutated from %#o to %#o", unsafePerm, infoAfter.Mode().Perm())
				}
			}

			stickyDir := filepath.Join(t.TempDir(), "sticky-dir")
			if err := os.MkdirAll(stickyDir, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(stickyDir, 0o777|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
			lease, err := AcquireRuntimeState(filepath.Join(stickyDir, ServerStateFile), RuntimeState{
				AdminAddr: "127.0.0.1:19214",
				Token:     "sticky-tok",
			})
			if err != nil {
				t.Fatalf("AcquireRuntimeState on sticky dir: %v", err)
			}
			_ = lease.Release()
			infoAfter, err := os.Stat(stickyDir)
			if err != nil {
				t.Fatal(err)
			}
			if infoAfter.Mode()&os.ModeSticky == 0 || infoAfter.Mode().Perm() != 0o777 {
				t.Fatalf("sticky dir mode mutated to %v", infoAfter.Mode())
			}
		})
	}
}

func TestAcquireRuntimeStateConcurrentDirCreationNonMutation(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	sharedDir := filepath.Join(base, "a", "b", "shared-state-dir")

	const workers = 8
	start := make(chan struct{})
	leases := make([]*StateLease, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			statePath := filepath.Join(sharedDir, "daemon-"+string(rune('a'+i))+".json")
			leases[i], errs[i] = AcquireRuntimeState(statePath, RuntimeState{
				AdminAddr: "127.0.0.1:19220",
				Token:     "concurrent-dir-token",
			})
		}()
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d AcquireRuntimeState failed: %v", i, errs[i])
		}
		if leases[i] != nil {
			_ = leases[i].Release()
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(sharedDir)
		if err != nil {
			t.Fatalf("Stat(%q): %v", sharedDir, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("sharedDir perm = %#o, want 0700", info.Mode().Perm())
		}
	}
}
