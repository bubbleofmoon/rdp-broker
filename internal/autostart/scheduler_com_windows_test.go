//go:build windows

package autostart

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"golang.org/x/sys/windows"
)

func TestCOMSchedulerABILayout(t *testing.T) {
	ptrSize := unsafe.Sizeof(uintptr(0))
	if ptrSize != 4 && ptrSize != 8 {
		t.Fatalf("unexpected pointer size %d", ptrSize)
	}

	wantVariantSize := uintptr(16)
	wantDispParamsSize := uintptr(16)
	wantExcepInfoSize := uintptr(32)
	if ptrSize == 8 {
		wantVariantSize = 24
		wantDispParamsSize = 24
		wantExcepInfoSize = 64
	}

	var v comVariant
	if got := unsafe.Sizeof(v); got != wantVariantSize {
		t.Fatalf("sizeof(comVariant) = %d, want %d", got, wantVariantSize)
	}
	if off := unsafe.Offsetof(v.vt); off != 0 {
		t.Fatalf("offsetof(comVariant.vt) = %d, want 0", off)
	}
	if off := unsafe.Offsetof(v.val); off != 8 {
		t.Fatalf("offsetof(comVariant.val) = %d, want 8", off)
	}
	if off := unsafe.Offsetof(v.val2); off != 8+ptrSize {
		t.Fatalf("offsetof(comVariant.val2) = %d, want %d", off, 8+ptrSize)
	}

	var dp dispParams
	if got := unsafe.Sizeof(dp); got != wantDispParamsSize {
		t.Fatalf("sizeof(dispParams) = %d, want %d", got, wantDispParamsSize)
	}
	if off := unsafe.Offsetof(dp.rgvarg); off != 0 {
		t.Fatalf("offsetof(dispParams.rgvarg) = %d, want 0", off)
	}
	if off := unsafe.Offsetof(dp.rgdispidNamedArgs); off != ptrSize {
		t.Fatalf("offsetof(dispParams.rgdispidNamedArgs) = %d, want %d", off, ptrSize)
	}
	if off := unsafe.Offsetof(dp.cArgs); off != 2*ptrSize {
		t.Fatalf("offsetof(dispParams.cArgs) = %d, want %d", off, 2*ptrSize)
	}
	if off := unsafe.Offsetof(dp.cNamedArgs); off != 2*ptrSize+4 {
		t.Fatalf("offsetof(dispParams.cNamedArgs) = %d, want %d", off, 2*ptrSize+4)
	}

	var ei excepInfo
	if got := unsafe.Sizeof(ei); got != wantExcepInfoSize {
		t.Fatalf("sizeof(excepInfo) = %d, want %d", got, wantExcepInfoSize)
	}
	wantBstrSourceOff := uintptr(4)
	wantDwHelpOff := uintptr(16)
	wantPfnOff := uintptr(24)
	wantScodeOff := uintptr(28)
	if ptrSize == 8 {
		wantBstrSourceOff = 8
		wantDwHelpOff = 32
		wantPfnOff = 48
		wantScodeOff = 56
	}
	if off := unsafe.Offsetof(ei.bstrSource); off != wantBstrSourceOff {
		t.Fatalf("offsetof(excepInfo.bstrSource) = %d, want %d", off, wantBstrSourceOff)
	}
	if off := unsafe.Offsetof(ei.dwHelpContext); off != wantDwHelpOff {
		t.Fatalf("offsetof(excepInfo.dwHelpContext) = %d, want %d", off, wantDwHelpOff)
	}
	if off := unsafe.Offsetof(ei.pfnDeferredFillIn); off != wantPfnOff {
		t.Fatalf("offsetof(excepInfo.pfnDeferredFillIn) = %d, want %d", off, wantPfnOff)
	}
	if off := unsafe.Offsetof(ei.scode); off != wantScodeOff {
		t.Fatalf("offsetof(excepInfo.scode) = %d, want %d", off, wantScodeOff)
	}

	// Verify exact XML fingerprinting strips BOM and outer whitespace without re-serializing.
	raw := "<Task><Settings><Enabled>true</Enabled></Settings></Task>"
	if taskXMLFingerprint("\ufeff  "+raw+"\r\n") != taskXMLFingerprint(raw) {
		t.Fatal("taskXMLFingerprint did not normalize BOM and outer whitespace consistently")
	}
	if taskXMLFingerprint(raw) == taskXMLFingerprint(strings.Replace(raw, "true", "false", 1)) {
		t.Fatal("taskXMLFingerprint collided for distinct XML")
	}
}

func TestCOMSchedulerWorkerCancellation(t *testing.T) {
	w := newCOMWorker()
	t.Cleanup(func() {
		w.close()
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
			t.Error("COM worker did not exit after close")
		}
	})

	// 1. Pre-canceled context returns immediately without executing.
	preCanceled, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	ran := false
	rep := w.submit(preCanceled, true, func(context.Context, *atomic.Bool) comReply {
		ran = true
		return comReply{}
	})
	if !errors.Is(rep.err, context.Canceled) || ran {
		t.Fatalf("pre-canceled submit: err=%v ran=%v", rep.err, ran)
	}

	// 2. Context canceled after mutation has started reports indeterminate outcome
	// and never blocks the worker when the reply arrives later.
	started := make(chan struct{})
	release := make(chan struct{})
	mutCtx, cancelMut := context.WithCancel(context.Background())
	doneCh := make(chan comReply, 1)
	go func() {
		doneCh <- w.submit(mutCtx, true, func(_ context.Context, mutated *atomic.Bool) comReply {
			mutated.Store(true)
			close(started)
			<-release
			return comReply{}
		})
	}()
	<-started
	cancelMut()
	gotMut := <-doneCh
	if !errors.Is(gotMut.err, context.Canceled) || !strings.Contains(gotMut.err.Error(), "indeterminate") {
		t.Fatalf("post-mutation cancel: got err=%v, want indeterminate wrapping context.Canceled", gotMut.err)
	}
	close(release)

	// 3. Subsequent request still succeeds on the same serialized worker.
	okRep := w.submit(context.Background(), false, func(context.Context, *atomic.Bool) comReply {
		return comReply{xml: "ok", exists: true}
	})
	if okRep.err != nil || !okRep.exists || okRep.xml != "ok" {
		t.Fatalf("worker unhealthy after canceled mutation: %+v", okRep)
	}
}

func TestCOMSchedulerFingerprintAndMissing(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		t.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to exercise native COM Task Scheduler")
	}
	ctx := t.Context()
	sched := newCOMTaskScheduler(execCommandRunner{})

	missingName := "rdp-broker-com-missing-" + rand.Text()
	if xmlText, exists, err := sched.QueryXML(ctx, missingName); err != nil || exists || xmlText != "" {
		t.Fatalf("QueryXML(missing) = (%q, %v, %v), want empty/false/nil", xmlText, exists, err)
	}
	if state, err := sched.QueryState(ctx, missingName); err != nil || state != taskMissing {
		t.Fatalf("QueryState(missing) = (%q, %v), want missing/nil", state, err)
	}
	if err := sched.RunChecked(ctx, missingName, strings.Repeat("a", 64)); !errors.Is(err, errTaskNotFound) {
		t.Fatalf("RunChecked(missing) err = %v, want errTaskNotFound", err)
	}
	if err := sched.DeleteChecked(ctx, missingName, strings.Repeat("a", 64)); !errors.Is(err, errTaskNotFound) {
		t.Fatalf("DeleteChecked(missing) err = %v, want errTaskNotFound", err)
	}

	// Register a real temporary inert task with a Unicode path.
	dir := testutil.ExecutableDir(t)
	unicodeDir := filepath.Join(dir, "临时 文件")
	writeTestExecutableInternal(t, filepath.Join(unicodeDir, "rdp-broker-background.exe"))
	exe := writeTestExecutableInternal(t, filepath.Join(unicodeDir, "rdp-broker.exe"))

	taskName := "rdp-broker-com-test-" + rand.Text()
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	schtasksExe := filepath.Join(systemDir, "schtasks.exe")
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, exists, err := sched.QueryXML(cleanCtx, taskName); err == nil && exists {
			if out, derr := exec.CommandContext(cleanCtx, schtasksExe, "/Delete", "/TN", taskName, "/F").CombinedOutput(); derr != nil {
				t.Errorf("cleanup temporary task %s: %v %s", taskName, derr, out)
			}
		}
	})

	mgr := New(Options{ExecPath: exe, ConfigDir: dir})
	mgr.backend.(*schtasksBackend).taskNameOverride = taskName
	if _, err := mgr.Enable(ctx, Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		t.Fatalf("Enable temporary task: %v", err)
	}

	xmlText, exists, err := sched.QueryXML(ctx, taskName)
	if err != nil || !exists {
		t.Fatalf("QueryXML(created) = (exists=%v, err=%v)", exists, err)
	}
	if !strings.Contains(xmlText, "临时 文件") {
		t.Fatalf("exported COM XML lost Unicode path segment:\n%s", xmlText)
	}
	state, err := sched.QueryState(ctx, taskName)
	if err != nil || state != taskReady {
		t.Fatalf("QueryState(created) = (%q, %v), want ready", state, err)
	}

	// Wrong fingerprint must reject RunChecked and DeleteChecked without mutating.
	badFP := strings.Repeat("0", 64)
	if err := sched.RunChecked(ctx, taskName, badFP); !errors.Is(err, errTaskFingerprintChanged) {
		t.Fatalf("RunChecked(wrong fp) err = %v, want errTaskFingerprintChanged", err)
	}
	if err := sched.DeleteChecked(ctx, taskName, badFP); !errors.Is(err, errTaskFingerprintChanged) {
		t.Fatalf("DeleteChecked(wrong fp) err = %v, want errTaskFingerprintChanged", err)
	}
	xmlAfter, existsAfter, err := sched.QueryXML(ctx, taskName)
	if err != nil || !existsAfter {
		t.Fatalf("task disappeared after rejected DeleteChecked: exists=%v err=%v", existsAfter, err)
	}
	realFP := taskXMLFingerprint(xmlText)
	if taskXMLFingerprint(xmlAfter) != realFP {
		t.Fatal("task XML changed unexpectedly after rejected operations")
	}

	// Matching fingerprint deletes cleanly via native COM DeleteTask.
	if err := sched.DeleteChecked(ctx, taskName, realFP); err != nil {
		t.Fatalf("DeleteChecked(valid fp): %v", err)
	}
	if _, exists, err := sched.QueryXML(ctx, taskName); err != nil || exists {
		t.Fatalf("QueryXML(after delete) = (exists=%v, err=%v), want false/nil", exists, err)
	}
}

type failOnExecRunner struct {
	t *testing.T
}

func (r failOnExecRunner) Run(_ context.Context, name string, args ...string) CommandResult {
	r.t.Fatalf("unexpected child command execution via runner: %s %v", name, args)
	return CommandResult{ExitCode: -1, Err: errors.New("unexpected exec")}
}

type jobObjectBasicAccountingInfo struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

func queryJobTotalProcesses(job windows.Handle) (uint32, error) {
	var info jobObjectBasicAccountingInfo
	var retLen uint32
	err := windows.QueryInformationJobObject(
		job,
		windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
		&retLen,
	)
	if err != nil {
		return 0, err
	}
	return info.TotalProcesses, nil
}

// Negative control proving native COM QueryXML / QueryState / Status / LoginTask
// / DeleteChecked spawn ZERO child processes, verified via:
// 1. Poisoned PATH with decoy schtasks/powershell executables,
// 2. A fail-fast CommandRunner, AND
// 3. A Win32 Job Object TotalProcesses counter with positive calibration.
func TestSchedulerZeroChildProcesses(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		t.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to exercise native COM zero-child-process control")
	}
	ctx := t.Context()

	// Create temporary inert task BEFORE enabling zero-child-process accounting
	// (Enable legitimately invokes System32\schtasks.exe /Create).
	dir := testutil.ExecutableDir(t)
	unicodeDir := filepath.Join(dir, "临时 文件")
	writeTestExecutableInternal(t, filepath.Join(unicodeDir, "rdp-broker-background.exe"))
	exe := writeTestExecutableInternal(t, filepath.Join(unicodeDir, "rdp-broker.exe"))

	taskName := "rdp-broker-com-zeroexec-" + rand.Text()
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	schtasksExe := filepath.Join(systemDir, "schtasks.exe")
	realSched := newCOMTaskScheduler(execCommandRunner{})
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, exists, err := realSched.QueryXML(cleanCtx, taskName); err == nil && exists {
			if out, derr := exec.CommandContext(cleanCtx, schtasksExe, "/Delete", "/TN", taskName, "/F").CombinedOutput(); derr != nil {
				t.Errorf("cleanup temporary task %s: %v %s", taskName, derr, out)
			}
		}
	})

	setupMgr := New(Options{ExecPath: exe, ConfigDir: dir})
	setupMgr.backend.(*schtasksBackend).taskNameOverride = taskName
	if _, err := setupMgr.Enable(ctx, Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		t.Fatalf("Enable fixture task: %v", err)
	}

	// Poison PATH with decoys that leave a marker if ever invoked.
	poisonDir := t.TempDir()
	marker := filepath.Join(poisonDir, "decoy-ran.txt")
	decoyCmd := "@echo decoy>\"" + marker + "\"\r\nexit /b 99\r\n"
	for _, name := range []string{"schtasks.exe", "schtasks.cmd", "powershell.exe", "powershell.cmd"} {
		if err := os.WriteFile(filepath.Join(poisonDir, name), []byte(decoyCmd), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", poisonDir+";"+os.Getenv("PATH"))

	// Attach an accounting-only Win32 Job Object to detect ANY CreateProcess call
	// (including absolute paths like C:\Windows\System32\WindowsPowerShell\...).
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject: %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(job) })
	jobActive := false
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err == nil {
		jobActive = true
	} else {
		t.Logf("AssignProcessToJobObject unavailable (%v); relying on poisoned PATH + failOnExecRunner", err)
	}

	// Build manager backed by native COM with a fail-on-exec runner.
	noExecSched := newCOMTaskScheduler(failOnExecRunner{t: t})
	mgr := New(Options{ExecPath: exe, ConfigDir: dir})
	b := mgr.backend.(*schtasksBackend)
	b.scheduler = noExecSched
	b.taskNameOverride = taskName

	var beforeProcs uint32
	if jobActive {
		beforeProcs, err = queryJobTotalProcesses(job)
		if err != nil {
			t.Fatalf("queryJobTotalProcesses(before): %v", err)
		}
	}

	xmlText, exists, err := noExecSched.QueryXML(ctx, taskName)
	if err != nil || !exists {
		t.Fatalf("QueryXML: exists=%v err=%v", exists, err)
	}
	if _, existsMissing, err := noExecSched.QueryXML(ctx, taskName+"-absent"); err != nil || existsMissing {
		t.Fatalf("QueryXML(absent): exists=%v err=%v", existsMissing, err)
	}
	if st, err := noExecSched.QueryState(ctx, taskName); err != nil || st != taskReady {
		t.Fatalf("QueryState: st=%q err=%v", st, err)
	}
	if st, err := mgr.Status(ctx); err != nil || !st.Enabled {
		t.Fatalf("Status: st=%+v err=%v", st, err)
	}
	loginTask, err := mgr.LoginTask(ctx)
	if err != nil || loginTask == nil {
		t.Fatalf("LoginTask: task=%v err=%v", loginTask, err)
	}
	if running, err := loginTask.Running(ctx); err != nil || running {
		t.Fatalf("LoginTask.Running: running=%v err=%v", running, err)
	}
	if err := noExecSched.DeleteChecked(ctx, taskName, taskXMLFingerprint(xmlText)); err != nil {
		t.Fatalf("DeleteChecked: %v", err)
	}

	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PATH decoy was executed (marker err=%v)", err)
	}
	if jobActive {
		afterProcs, err := queryJobTotalProcesses(job)
		if err != nil {
			t.Fatalf("queryJobTotalProcesses(after): %v", err)
		}
		if afterProcs != beforeProcs {
			t.Fatalf("native COM scheduler spawned %d child process(es) (before=%d after=%d)", afterProcs-beforeProcs, beforeProcs, afterProcs)
		}
		// Positive calibration: confirm the Job Object actually counts child spawns.
		cmdExe := filepath.Join(systemDir, "cmd.exe")
		if err := exec.CommandContext(ctx, cmdExe, "/c", "exit", "0").Run(); err != nil {
			t.Fatalf("calibration child process failed: %v", err)
		}
		calibratedProcs, err := queryJobTotalProcesses(job)
		if err != nil {
			t.Fatalf("queryJobTotalProcesses(calibrated): %v", err)
		}
		if calibratedProcs <= afterProcs {
			t.Fatalf("Job Object calibration failed: before=%d afterChild=%d", afterProcs, calibratedProcs)
		}
	}
}

func BenchmarkSchedulerLookup(b *testing.B) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		b.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to benchmark native COM Task Scheduler lookup")
	}
	ctx := context.Background()
	dir := testutil.ExecutableDir(b)
	exeDir := filepath.Join(dir, "bench")
	if err := os.MkdirAll(exeDir, 0o700); err != nil {
		b.Fatal(err)
	}
	for _, name := range []string{"rdp-broker.exe", "rdp-broker-background.exe"} {
		if err := os.WriteFile(filepath.Join(exeDir, name), []byte("fixture"), 0o700); err != nil {
			b.Fatal(err)
		}
	}
	exe := filepath.Join(exeDir, "rdp-broker.exe")
	taskName := "rdp-broker-com-bench-" + rand.Text()
	sched := newCOMTaskScheduler(execCommandRunner{})
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		b.Fatal(err)
	}
	schtasksExe := filepath.Join(systemDir, "schtasks.exe")
	b.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, exists, err := sched.QueryXML(cleanCtx, taskName); err == nil && exists {
			_ = exec.CommandContext(cleanCtx, schtasksExe, "/Delete", "/TN", taskName, "/F").Run()
		}
	})

	mgr := New(Options{ExecPath: exe, ConfigDir: dir})
	mgr.backend.(*schtasksBackend).taskNameOverride = taskName
	if _, err := mgr.Enable(ctx, Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		b.Fatalf("Enable benchmark task: %v", err)
	}

	// Warm up COM worker once before timing loop.
	if _, exists, err := sched.QueryXML(ctx, taskName); err != nil || !exists {
		b.Fatalf("warmup QueryXML: exists=%v err=%v", exists, err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, exists, err := sched.QueryXML(ctx, taskName); err != nil || !exists {
			b.Fatalf("QueryXML: exists=%v err=%v", exists, err)
		}
	}
}
