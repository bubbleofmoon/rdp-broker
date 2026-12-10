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

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestRuntimeStateRefusesUnrelatedMalformedJSON(t *testing.T) {
	t.Parallel()
	for _, unrelated := range []string{
		`{"message":"started_at",`,
		`{"message":"unrelated","started_at":"2026-12-10`,
		`{"started_at":"2026-12-10`,
		`{"admin_addr":"127.0.0.1:12345","unrelated":`,
		`{"message":{"admin_addr":"nested"},`,
		`{"message":"quoted \"admin_addr\": value",`,
	} {
		path := filepath.Join(t.TempDir(), ServerStateFile)
		if err := securefile.WriteOwnerOnlyFile(path, []byte(unrelated)); err != nil {
			t.Fatal(err)
		}
		if _, err := LookupLiveRuntimeState(path); err == nil || !strings.Contains(err.Error(), "non-state file") {
			t.Fatalf("LookupLiveRuntimeState(%q) = %v, want non-state refusal", unrelated, err)
		}
		lease, err := AcquireRuntimeState(path, RuntimeState{AdminAddr: "127.0.0.1:12345", Token: "test-token"})
		if err == nil || !strings.Contains(err.Error(), "non-state file") {
			_ = lease.Release()
			t.Fatalf("AcquireRuntimeState(%q) = %v, want non-state refusal", unrelated, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != unrelated {
			t.Fatalf("unrelated file changed: %q, %v", got, err)
		}
	}
	if !looksLikeRuntimeStateData([]byte("{\"admin_addr\" \t : \"127.0.0.1")) {
		t.Fatal("torn state with whitespace before the colon was not recognized")
	}
}

func TestAcquireRuntimeStateRefusalPreservesExistingLock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ServerStateFile)
	if err := securefile.WriteOwnerOnlyFile(path, []byte(`{"unrelated":"data"}`)); err != nil {
		t.Fatal(err)
	}
	lockPath := path + ".lock"
	const companion = "pre-existing companion"
	if err := securefile.WriteOwnerOnlyFile(lockPath, []byte(companion)); err != nil {
		t.Fatal(err)
	}
	lease, err := AcquireRuntimeState(path, RuntimeState{AdminAddr: "127.0.0.1:12345", Token: "test-token"})
	if err == nil || !strings.Contains(err.Error(), "refuse overwriting non-state file") {
		_ = lease.Release()
		t.Fatalf("AcquireRuntimeState = %v, want non-state refusal", err)
	}
	if got, err := os.ReadFile(lockPath); err != nil || string(got) != companion {
		t.Fatalf("pre-existing lock changed: %q, %v", got, err)
	}
}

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

func TestAcquireRuntimeStateRejectsUnsafeParentDir(t *testing.T) {
	t.Parallel()

	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireRuntimeState(filepath.Join(notADir, ServerStateFile), RuntimeState{
		AdminAddr: "127.0.0.1:19211",
		Token:     "tok",
	}); err == nil {
		t.Fatal("expected AcquireRuntimeState with non-directory parent to fail")
	}

	if runtime.GOOS != "windows" {
		unsafeDir := filepath.Join(t.TempDir(), "unsafe-dir")
		if err := os.MkdirAll(unsafeDir, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafeDir, 0o775); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(unsafeDir); err == nil && info.Mode().Perm() == 0o775 {
			if _, err := AcquireRuntimeState(filepath.Join(unsafeDir, ServerStateFile), RuntimeState{
				AdminAddr: "127.0.0.1:19213",
				Token:     "tok",
			}); err == nil {
				t.Fatal("expected AcquireRuntimeState on unsafe 0775 dir to fail")
			}
		}
	}
}

func TestLookupLiveRuntimeState(t *testing.T) {
	t.Parallel()

	t.Run("empty_and_missing_path_return_ErrNoRuntimeState_without_creating_lock", func(t *testing.T) {
		for _, empty := range []string{"", "   "} {
			if _, err := LookupLiveRuntimeState(empty); !errors.Is(err, ErrNoRuntimeState) {
				t.Fatalf("LookupLiveRuntimeState(%q) err = %v, want ErrNoRuntimeState", empty, err)
			}
		}

		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		if _, err := LookupLiveRuntimeState(statePath); !errors.Is(err, ErrNoRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(missing) err = %v, want ErrNoRuntimeState", err)
		}
		if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no lock file created, stat err = %v", err)
		}
	})

	t.Run("live_lock_holder_returns_RuntimeState_and_preserves_files", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		want := RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: "127.0.0.1:19303",
			Token:     "live-token",
			SOCKSAddr: "127.0.0.1:1080",
			StartedAt: time.Now().UTC().Truncate(time.Millisecond),
		}
		lease, err := AcquireRuntimeState(statePath, want)
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = lease.Release() }()

		got, err := LookupLiveRuntimeState(statePath)
		if err != nil {
			t.Fatalf("LookupLiveRuntimeState(held): %v", err)
		}
		if got.PID != want.PID || got.AdminAddr != want.AdminAddr || got.Token != want.Token || got.SOCKSAddr != want.SOCKSAddr || !got.StartedAt.Equal(want.StartedAt) {
			t.Fatalf("LookupLiveRuntimeState(held) = %+v, want %+v", got, want)
		}
		if _, err := os.Stat(statePath); err != nil {
			t.Fatalf("expected state file preserved while held: %v", err)
		}
		if _, err := os.Stat(statePath + ".lock"); err != nil {
			t.Fatalf("expected lock file preserved while held: %v", err)
		}
	})

	t.Run("live_lock_holder_with_corrupt_state_returns_read_error_without_deleting", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		lease, err := AcquireRuntimeState(statePath, RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: "127.0.0.1:19304",
			Token:     "live-token",
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = lease.Release() }()

		if err := os.WriteFile(statePath, []byte("{corrupt"), 0o600); err != nil {
			t.Fatalf("WriteFile corrupt state: %v", err)
		}
		if _, err := LookupLiveRuntimeState(statePath); err == nil || errors.Is(err, ErrNoRuntimeState) || errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(held corrupt) err = %v, want parse error", err)
		}
		if _, err := os.Stat(statePath); err != nil {
			t.Fatalf("expected state file preserved while held: %v", err)
		}
		if _, err := os.Stat(statePath + ".lock"); err != nil {
			t.Fatalf("expected lock file preserved while held: %v", err)
		}
	})

	t.Run("unheld_state_without_lock_file_removes_state_and_returns_ErrStaleRuntimeState", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		raw, err := json.Marshal(RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: "127.0.0.1:19301",
			Token:     "stale-token",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(statePath, raw); err != nil {
			t.Fatal(err)
		}

		if _, err := LookupLiveRuntimeState(statePath); !errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(no lock) err = %v, want ErrStaleRuntimeState", err)
		}
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale state file removed, stat err = %v", err)
		}
		if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no stray lock file, stat err = %v", err)
		}
	})

	t.Run("released_lock_with_live_non_owner_pid_removes_state_and_lock", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		cmd, stop := startHelperProcess(t)
		defer stop()

		raw, err := json.Marshal(RuntimeState{
			PID:       cmd.Process.Pid,
			AdminAddr: "127.0.0.1:19302",
			Token:     "stale-token",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(statePath, raw); err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(statePath+".lock", nil); err != nil {
			t.Fatal(err)
		}

		if _, err := LookupLiveRuntimeState(statePath); !errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(unheld lock) err = %v, want ErrStaleRuntimeState", err)
		}
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale state file removed, stat err = %v", err)
		}
		if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale lock file removed, stat err = %v", err)
		}
	})

	t.Run("corrupt_unheld_state_file_is_removed_and_returns_ErrStaleRuntimeState", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		if err := securefile.WriteOwnerOnlyFile(statePath, []byte(`{"pid":1234,"admin_addr":"127.0.0.1`)); err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(statePath+".lock", nil); err != nil {
			t.Fatal(err)
		}

		if _, err := LookupLiveRuntimeState(statePath); !errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(corrupt) err = %v, want ErrStaleRuntimeState", err)
		}
		if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected corrupt state file removed, stat err = %v", err)
		}
		if _, err := os.Stat(statePath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no stray lock file, stat err = %v", err)
		}
	})

	t.Run("real_cross_process_lock_holder_and_clean_release", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "xproc", ServerStateFile)
		cmd := exec.Command(os.Args[0], "-test.run=^TestAcquireRuntimeStateRaceHelper$")
		cmd.Env = append(os.Environ(),
			"RDP_BROKER_LEASE_HELPER=1",
			"RDP_BROKER_LEASE_PATH="+statePath,
			"RDP_BROKER_LEASE_ADDR=127.0.0.1:19305",
			"RDP_BROKER_LEASE_HOLD=1",
		)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		t.Cleanup(func() {
			_ = stdin.Close()
			if cmd.Process != nil && cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		})

		acquired := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			if sc.Scan() {
				acquired <- strings.TrimSpace(sc.Text())
				return
			}
			acquired <- ""
		}()
		select {
		case gotStatus := <-acquired:
			if gotStatus != "ACQUIRED" {
				t.Fatalf("helper status = %q, want ACQUIRED", gotStatus)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for cross-process lease helper")
		}

		got, err := LookupLiveRuntimeState(statePath)
		if err != nil {
			t.Fatalf("LookupLiveRuntimeState(cross-process held): %v", err)
		}
		if got.PID != cmd.Process.Pid || got.AdminAddr != "127.0.0.1:19305" {
			t.Fatalf("LookupLiveRuntimeState = %+v, want PID=%d AdminAddr=127.0.0.1:19305", got, cmd.Process.Pid)
		}

		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper wait: %v", err)
		}

		if _, err := LookupLiveRuntimeState(statePath); !errors.Is(err, ErrNoRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(after release) err = %v, want ErrNoRuntimeState", err)
		}
	})

	t.Run("lock_contention_with_disappearing_state_file_returns_ErrNoRuntimeState", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		lock, err := securefile.AcquireFileLock(statePath + ".lock")
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		defer func() { _ = lock.Release() }()

		raw, err := json.Marshal(RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: "127.0.0.1:19306",
			Token:     "disappearing-tok",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}

		stopToggle := make(chan struct{})
		var toggleWG sync.WaitGroup
		toggleWG.Add(1)
		go func() {
			defer toggleWG.Done()
			for {
				select {
				case <-stopToggle:
					return
				default:
				}
				_ = securefile.WriteOwnerOnlyFile(statePath, raw)
				_ = os.Remove(statePath)
			}
		}()

		for i := 0; i < 200; i++ {
			_, lerr := LookupLiveRuntimeState(statePath)
			if lerr != nil && !errors.Is(lerr, ErrNoRuntimeState) {
				close(stopToggle)
				toggleWG.Wait()
				t.Fatalf("LookupLiveRuntimeState under lock contention + remove returned %v, want nil or ErrNoRuntimeState", lerr)
			}
		}
		close(stopToggle)
		toggleWG.Wait()
	})

	t.Run("refuses_directory_and_non_state_user_file_deletion", func(t *testing.T) {
		dir := t.TempDir()
		subDir := filepath.Join(dir, "subdir")
		if err := os.Mkdir(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := LookupLiveRuntimeState(subDir); err == nil {
			t.Fatal("LookupLiveRuntimeState(dir) succeeded, want error")
		}
		if _, err := os.Stat(subDir); err != nil {
			t.Fatalf("expected directory preserved: %v", err)
		}

		userKey := filepath.Join(dir, "user-key.pem")
		keyBody := []byte("-----BEGIN PRIVATE KEY-----\nsecret-user-data\n")
		if err := securefile.WriteOwnerOnlyFile(userKey, keyBody); err != nil {
			t.Fatal(err)
		}
		if _, err := LookupLiveRuntimeState(userKey); err == nil || errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(non-state user file) = %v, want non-stale refusal error", err)
		}
		got, err := os.ReadFile(userKey)
		if err != nil || string(got) != string(keyBody) {
			t.Fatalf("user file was deleted or modified: (%q, %v)", got, err)
		}
		if _, err := os.Stat(userKey + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected newly created lock removed, stat err = %v", err)
		}

		unrelatedCreds := filepath.Join(dir, "api-creds.json")
		credsBody := []byte(`{"token":"secret-api-key"}`)
		if err := securefile.WriteOwnerOnlyFile(unrelatedCreds, credsBody); err != nil {
			t.Fatal(err)
		}
		if _, err := LookupLiveRuntimeState(unrelatedCreds); err == nil || errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(unrelated token JSON) = %v, want non-stale refusal", err)
		}
		gotCreds, err := os.ReadFile(unrelatedCreds)
		if err != nil || string(gotCreds) != string(credsBody) {
			t.Fatalf("unrelated token JSON deleted or modified: (%q, %v)", gotCreds, err)
		}

		ambiguousPath := filepath.Join(dir, "ambiguous.json")
		ambiguousBody := []byte("{not-json")
		if err := securefile.WriteOwnerOnlyFile(ambiguousPath, ambiguousBody); err != nil {
			t.Fatal(err)
		}
		if _, err := LookupLiveRuntimeState(ambiguousPath); err == nil || errors.Is(err, ErrStaleRuntimeState) {
			t.Fatalf("LookupLiveRuntimeState(ambiguous) = %v, want non-stale refusal", err)
		}
		gotAmb, err := os.ReadFile(ambiguousPath)
		if err != nil || string(gotAmb) != string(ambiguousBody) {
			t.Fatalf("ambiguous file deleted or modified: (%q, %v)", gotAmb, err)
		}
	})
}
