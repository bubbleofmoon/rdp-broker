//go:build windows

package autostart

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

	preCanceled, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	ran := false
	rep, startedPre := w.submit(preCanceled, true, func(context.Context, *atomic.Int32) comReply {
		ran = true
		return comReply{}
	})
	if !errors.Is(rep.err, context.Canceled) || ran || startedPre {
		t.Fatalf("pre-canceled submit: err=%v ran=%v started=%v", rep.err, ran, startedPre)
	}

	var preMarkedState atomic.Int32
	preMarkedState.Store(reqCanceled)
	preMarkedCallbackRan := false
	err := beginMutation(context.Background(), &preMarkedState)
	if err == nil {
		preMarkedCallbackRan = true
	}
	if !errors.Is(err, context.Canceled) || preMarkedCallbackRan || preMarkedState.Load() != reqCanceled {
		t.Fatalf("beginMutation(live ctx, reqCanceled): err=%v ran=%v state=%d", err, preMarkedCallbackRan, preMarkedState.Load())
	}

	enteredBeforeMut := make(chan struct{})
	releaseBeforeMut := make(chan struct{})
	workerDoneBeforeMut := make(chan struct{})
	var mutatedBeforeCancel atomic.Bool
	preMutCtx, cancelPreMut := context.WithCancel(context.Background())
	preMutDone := make(chan comReply, 1)
	go func() {
		r, _ := w.submit(preMutCtx, true, func(ctx context.Context, state *atomic.Int32) comReply {
			defer close(workerDoneBeforeMut)
			close(enteredBeforeMut)
			<-releaseBeforeMut
			if err := beginMutation(ctx, state); err != nil {
				return comReply{err: err}
			}
			mutatedBeforeCancel.Store(true)
			return comReply{}
		})
		preMutDone <- r
	}()
	<-enteredBeforeMut
	cancelPreMut()
	gotPreMut := <-preMutDone
	if !errors.Is(gotPreMut.err, context.Canceled) || strings.Contains(gotPreMut.err.Error(), "indeterminate") {
		t.Fatalf("pre-mutation cancel: got err=%v, want plain context.Canceled", gotPreMut.err)
	}
	close(releaseBeforeMut)
	<-workerDoneBeforeMut
	if mutatedBeforeCancel.Load() {
		t.Fatal("worker executed mutation after caller won cancel CAS")
	}

	started := make(chan struct{})
	release := make(chan struct{})
	mutCtx, cancelMut := context.WithCancel(context.Background())
	doneCh := make(chan comReply, 1)
	go func() {
		r, _ := w.submit(mutCtx, true, func(ctx context.Context, state *atomic.Int32) comReply {
			if err := beginMutation(ctx, state); err != nil {
				return comReply{err: err}
			}
			close(started)
			<-release
			return comReply{}
		})
		doneCh <- r
	}()
	<-started
	cancelMut()
	gotMut := <-doneCh
	if !errors.Is(gotMut.err, context.Canceled) || !strings.Contains(gotMut.err.Error(), "indeterminate") {
		t.Fatalf("post-mutation cancel: got err=%v, want indeterminate wrapping context.Canceled", gotMut.err)
	}
	close(release)

	okRep, _ := w.submit(context.Background(), false, func(context.Context, *atomic.Int32) comReply {
		return comReply{xml: "ok", exists: true}
	})
	if okRep.err != nil || !okRep.exists || okRep.xml != "ok" {
		t.Fatalf("worker unhealthy after canceled mutation: %+v", okRep)
	}

	xmlDir := t.TempDir()
	preCancelXML := filepath.Join(xmlDir, "precancel.xml")
	if err := os.WriteFile(preCancelXML, []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	preCancelSched := &comTaskScheduler{runner: failOnExecRunner{t: t}, worker: w}
	if err := preCancelSched.CreateXML(preCanceled, "unused-task", preCancelXML); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateXML(pre-canceled) err = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(preCancelXML); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CreateXML(pre-canceled) leaked %s (stat err=%v)", preCancelXML, err)
	}

	inFlightXML := filepath.Join(xmlDir, "inflight.xml")
	if err := os.WriteFile(inFlightXML, []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	createStarted := make(chan struct{})
	releaseCreate := make(chan struct{})
	createDone := make(chan struct{})
	inFlightRunner := blockingFuncRunner(func(_ context.Context, _ string, _ ...string) CommandResult {
		defer close(createDone)
		close(createStarted)
		<-releaseCreate
		if _, err := os.Stat(inFlightXML); err != nil {
			t.Errorf("staged XML removed while CreateXML runner still held it: %v", err)
		}
		return CommandResult{ExitCode: 1, Err: errors.New("killed")}
	})
	inFlightSched := &comTaskScheduler{runner: inFlightRunner, worker: w}
	createCtx, cancelCreate := context.WithCancel(context.Background())
	createErrCh := make(chan error, 1)
	go func() {
		createErrCh <- inFlightSched.CreateXML(createCtx, "unused-task", inFlightXML)
	}()
	<-createStarted
	cancelCreate()
	if err := <-createErrCh; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "indeterminate") {
		t.Fatalf("CreateXML(in-flight cancel) err = %v, want indeterminate wrapping context.Canceled", err)
	}
	close(releaseCreate)
	<-createDone
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := os.Stat(inFlightXML)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CreateXML(in-flight cancel) leaked %s after runner exit (stat err=%v)", inFlightXML, err)
		}
		time.Sleep(10 * time.Millisecond)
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
	cleanupTestTask(t, schtasksExe, taskName)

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

	if err := sched.DeleteChecked(ctx, taskName, realFP); err != nil {
		t.Fatalf("DeleteChecked(valid fp): %v", err)
	}
	if _, exists, err := sched.QueryXML(ctx, taskName); err != nil || exists {
		t.Fatalf("QueryXML(after delete) = (exists=%v, err=%v), want false/nil", exists, err)
	}
}

type blockingFuncRunner func(ctx context.Context, name string, args ...string) CommandResult

func (f blockingFuncRunner) Run(ctx context.Context, name string, args ...string) CommandResult {
	return f(ctx, name, args...)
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
	var pinner runtime.Pinner
	pinner.Pin(&info)
	defer pinner.Unpin()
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

func TestSchedulerZeroChildProcesses(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		t.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to exercise native COM zero-child-process control")
	}
	ctx := t.Context()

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
	cleanupTestTask(t, schtasksExe, taskName)

	setupMgr := New(Options{ExecPath: exe, ConfigDir: dir})
	setupMgr.backend.(*schtasksBackend).taskNameOverride = taskName
	if _, err := setupMgr.Enable(ctx, Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		t.Fatalf("Enable fixture task: %v", err)
	}

	poisonDir := t.TempDir()
	marker := filepath.Join(poisonDir, "decoy-ran.txt")
	decoyCmd := "@echo decoy>\"" + marker + "\"\r\nexit /b 99\r\n"
	for _, name := range []string{"schtasks.exe", "schtasks.cmd", "powershell.exe", "powershell.cmd"} {
		if err := os.WriteFile(filepath.Join(poisonDir, name), []byte(decoyCmd), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", poisonDir+";"+os.Getenv("PATH"))

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject: %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(job) })
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		t.Fatalf("AssignProcessToJobObject: %v", err)
	}

	noExecSched := newCOMTaskScheduler(failOnExecRunner{t: t})
	mgr := New(Options{ExecPath: exe, ConfigDir: dir})
	b := mgr.backend.(*schtasksBackend)
	b.scheduler = noExecSched
	b.taskNameOverride = taskName

	beforeProcs, err := queryJobTotalProcesses(job)
	if err != nil {
		t.Fatalf("queryJobTotalProcesses(before): %v", err)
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
	afterProcs, err := queryJobTotalProcesses(job)
	if err != nil {
		t.Fatalf("queryJobTotalProcesses(after): %v", err)
	}
	if afterProcs != beforeProcs {
		t.Fatalf("native COM scheduler spawned %d child process(es) (before=%d after=%d)", afterProcs-beforeProcs, beforeProcs, afterProcs)
	}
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
	cleanupTestTask(b, schtasksExe, taskName)

	mgr := New(Options{ExecPath: exe, ConfigDir: dir})
	mgr.backend.(*schtasksBackend).taskNameOverride = taskName
	if _, err := mgr.Enable(ctx, Config{
		SOCKSAddr:     DefaultSOCKSAddr,
		CanonicalLink: testWindowsSampleLink,
		AllowSave:     true,
	}); err != nil {
		b.Fatalf("Enable benchmark task: %v", err)
	}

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
