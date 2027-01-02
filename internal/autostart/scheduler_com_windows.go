//go:build windows

package autostart

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modOle32    = windows.NewLazySystemDLL("ole32.dll")
	modOleAut32 = windows.NewLazySystemDLL("oleaut32.dll")

	procCoInitializeEx   = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize   = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance = modOle32.NewProc("CoCreateInstance")

	procSysAllocString = modOleAut32.NewProc("SysAllocString")
	procSysFreeString  = modOleAut32.NewProc("SysFreeString")
	procSysStringLen   = modOleAut32.NewProc("SysStringLen")
	procVariantInit    = modOleAut32.NewProc("VariantInit")
	procVariantClear   = modOleAut32.NewProc("VariantClear")
)

var (
	// CLSID_TaskScheduler {0F87369F-A4E5-4CFC-BD3E-73E6154572DD}
	clsidTaskScheduler = windows.GUID{
		Data1: 0x0f87369f,
		Data2: 0xa4e5,
		Data3: 0x4cfc,
		Data4: [8]byte{0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd},
	}
	// IID_IDispatch {00020400-0000-0000-C000-000000000046}
	iidIDispatch = windows.GUID{
		Data1: 0x00020400,
		Data2: 0x0000,
		Data3: 0x0000,
		Data4: [8]byte{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	iidNull = windows.GUID{}
)

const (
	coinitMultithreaded = 0x0
	clsctxInprocServer  = 0x1
	clsctxLocalServer   = 0x4

	dispatchMethod      uint16 = 0x1
	dispatchPropertyGet uint16 = 0x2
	localeUserDefault   uint32 = 0x0400

	vtEmpty    uint16 = 0
	vtI2       uint16 = 2
	vtI4       uint16 = 3
	vtBSTR     uint16 = 8
	vtDispatch uint16 = 9
	vtUI4      uint16 = 19
	vtInt      uint16 = 22
	vtUInt     uint16 = 23

	sOK             int32 = 0
	sFalse          int32 = 1
	hrFileNotFound  int32 = -2147024894 // 0x80070002 ERROR_FILE_NOT_FOUND
	hrPathNotFound  int32 = -2147024893 // 0x80070003 ERROR_PATH_NOT_FOUND
	hrInvalidArg    int32 = -2147024809 // 0x80070057 E_INVALIDARG
	hrUnexpected    int32 = -2147418113 // 0x8000FFFF E_UNEXPECTED
	hrDispException int32 = -2147352567 // 0x80020009 DISP_E_EXCEPTION

	// Every UTF-16 code unit encodes to at least 1 UTF-8 byte, so capping
	// UTF-16 length slightly above maxTaskXMLBytes (allowing BOM/whitespace)
	// bounds allocations before decoding to Go string.
	maxTaskXMLUTF16Units uint32 = maxTaskXMLBytes + 1024

	comWorkerQueueCap = 16
)

// comVariant matches Win32 VARIANT (24 bytes on 64-bit, 16 bytes on 32-bit).
type comVariant struct {
	vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	val        uintptr
	val2       uintptr
}

// dispParams matches Win32 DISPPARAMS (24 bytes on 64-bit, 16 bytes on 32-bit).
type dispParams struct {
	rgvarg            *comVariant
	rgdispidNamedArgs *int32
	cArgs             uint32
	cNamedArgs        uint32
}

// excepInfo matches Win32 EXCEPINFO (64 bytes on 64-bit, 32 bytes on 32-bit).
type excepInfo struct {
	wCode             uint16
	wReserved         uint16
	bstrSource        uintptr
	bstrDescription   uintptr
	bstrHelpFile      uintptr
	dwHelpContext     uint32
	pvReserved        uintptr
	pfnDeferredFillIn uintptr
	scode             int32
}

type iDispatchVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr
}

type iDispatch struct {
	vtbl *iDispatchVtbl
}

func (d *iDispatch) release() {
	if d == nil {
		return
	}
	_, _, _ = syscall.SyscallN(d.vtbl.release, uintptr(unsafe.Pointer(d)))
}

func (d *iDispatch) getDispID(name string) (int32, int32) {
	u16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, hrInvalidArg
	}
	namePtr := u16
	var dispID int32
	r1, _, _ := syscall.SyscallN(
		d.vtbl.getIDsOfNames,
		uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(&iidNull)),
		uintptr(unsafe.Pointer(&namePtr)),
		1,
		uintptr(localeUserDefault),
		uintptr(unsafe.Pointer(&dispID)),
	)
	runtime.KeepAlive(u16)
	runtime.KeepAlive(&namePtr)
	runtime.KeepAlive(&dispID)
	runtime.KeepAlive(&iidNull)
	return dispID, int32(r1)
}

// invoke calls IDispatch::Invoke with args in natural left-to-right order
// (internally reversed into DISPPARAMS.rgvarg as required by OLE Automation).
// On success (hr >= 0), the caller owns the returned comVariant and must clear it.
func (d *iDispatch) invoke(name string, flags uint16, args ...comVariant) (comVariant, int32, uint16) {
	dispID, hr := d.getDispID(name)
	if hr < 0 {
		return comVariant{}, hr, 0
	}

	var dp dispParams
	var rev []comVariant
	if len(args) > 0 {
		rev = make([]comVariant, len(args))
		for i := range args {
			rev[len(args)-1-i] = args[i]
		}
		dp.rgvarg = &rev[0]
		dp.cArgs = uint32(len(rev))
	}

	var result comVariant
	_, _, _ = procVariantInit.Call(uintptr(unsafe.Pointer(&result)))
	var ei excepInfo
	defer freeExcepInfo(&ei)
	var argErr uint32

	r1, _, _ := syscall.SyscallN(
		d.vtbl.invoke,
		uintptr(unsafe.Pointer(d)),
		uintptr(uint32(dispID)),
		uintptr(unsafe.Pointer(&iidNull)),
		uintptr(localeUserDefault),
		uintptr(flags),
		uintptr(unsafe.Pointer(&dp)),
		uintptr(unsafe.Pointer(&result)),
		uintptr(unsafe.Pointer(&ei)),
		uintptr(unsafe.Pointer(&argErr)),
	)
	runtime.KeepAlive(args)
	runtime.KeepAlive(rev)
	runtime.KeepAlive(&dp)
	runtime.KeepAlive(&result)
	runtime.KeepAlive(&ei)
	runtime.KeepAlive(&argErr)
	runtime.KeepAlive(&iidNull)

	hr = int32(r1)
	if hr == hrDispException {
		if ei.pfnDeferredFillIn != 0 {
			_, _, _ = syscall.SyscallN(ei.pfnDeferredFillIn, uintptr(unsafe.Pointer(&ei)))
		}
		if ei.scode != 0 {
			hr = ei.scode
		}
		variantClear(&result)
		return comVariant{}, hr, ei.wCode
	}
	if hr < 0 {
		variantClear(&result)
		return comVariant{}, hr, 0
	}
	return result, hr, 0
}

func freeExcepInfo(ei *excepInfo) {
	if ei == nil {
		return
	}
	if ei.bstrSource != 0 {
		_, _, _ = procSysFreeString.Call(ei.bstrSource)
		ei.bstrSource = 0
	}
	if ei.bstrDescription != 0 {
		_, _, _ = procSysFreeString.Call(ei.bstrDescription)
		ei.bstrDescription = 0
	}
	if ei.bstrHelpFile != 0 {
		_, _, _ = procSysFreeString.Call(ei.bstrHelpFile)
		ei.bstrHelpFile = 0
	}
}

func variantClear(v *comVariant) {
	if v == nil {
		return
	}
	_, _, _ = procVariantClear.Call(uintptr(unsafe.Pointer(v)))
	runtime.KeepAlive(v)
}

func newBSTRVariant(s string) (comVariant, error) {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return comVariant{}, fmt.Errorf("%w: invalid COM string", errSchedulerUnavailable)
	}
	bstr, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(&u16[0])))
	runtime.KeepAlive(u16)
	if bstr == 0 {
		return comVariant{}, fmt.Errorf("%w: SysAllocString failed", errSchedulerUnavailable)
	}
	return comVariant{vt: vtBSTR, val: bstr}, nil
}

// takeDispatch transfers single-owner custody of a VT_DISPATCH pointer out of v,
// clearing v to VT_EMPTY so a deferred variantClear(&v) will not double-release.
func (v *comVariant) takeDispatch() (*iDispatch, error) {
	if v.vt != vtDispatch || v.val == 0 {
		return nil, fmt.Errorf("%w: unexpected COM dispatch result (vt=%d)", errSchedulerUnavailable, v.vt)
	}
	d := *(**iDispatch)(unsafe.Pointer(&v.val))
	v.vt = vtEmpty
	v.val = 0
	v.val2 = 0
	return d, nil
}

func (v *comVariant) readBSTR(maxUnits uint32) (string, error) {
	if v.vt != vtBSTR {
		return "", fmt.Errorf("%w: unexpected COM string result (vt=%d)", errSchedulerUnavailable, v.vt)
	}
	if v.val == 0 {
		return "", nil
	}
	n, _, _ := procSysStringLen.Call(v.val)
	if n > uintptr(maxUnits) {
		return "", errors.New("oversized login task")
	}
	if n == 0 {
		return "", nil
	}
	ptr := *(**uint16)(unsafe.Pointer(&v.val))
	u16 := unsafe.Slice(ptr, int(n))
	decoded := string(utf16.Decode(u16))
	runtime.KeepAlive(v)
	return decoded, nil
}

func (v *comVariant) readInt32() (int32, error) {
	switch v.vt {
	case vtI2:
		return int32(int16(v.val)), nil
	case vtI4, vtInt:
		return int32(v.val), nil
	case vtUI4, vtUInt:
		return int32(uint32(v.val)), nil
	default:
		return 0, fmt.Errorf("%w: unexpected COM integer result (vt=%d)", errSchedulerUnavailable, v.vt)
	}
}

func coInitializeEx(flags uint32) int32 {
	r1, _, _ := procCoInitializeEx.Call(0, uintptr(flags))
	return int32(r1)
}

func coUninitialize() {
	_, _, _ = procCoUninitialize.Call()
}

func coCreateTaskScheduler() (*iDispatch, int32) {
	var svc *iDispatch
	r1, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidTaskScheduler)),
		0,
		uintptr(clsctxInprocServer|clsctxLocalServer),
		uintptr(unsafe.Pointer(&iidIDispatch)),
		uintptr(unsafe.Pointer(&svc)),
	)
	runtime.KeepAlive(&clsidTaskScheduler)
	runtime.KeepAlive(&iidIDispatch)
	hr := int32(r1)
	if hr < 0 {
		return nil, hr
	}
	if svc == nil {
		return nil, hrUnexpected
	}
	return svc, hr
}

func formatCOMError(op string, hr int32, wCode uint16) error {
	if wCode != 0 {
		return fmt.Errorf("%w: Task Scheduler %s failed (hr=0x%08x, wCode=%d)", errSchedulerUnavailable, op, uint32(hr), wCode)
	}
	return fmt.Errorf("%w: Task Scheduler %s failed (hr=0x%08x)", errSchedulerUnavailable, op, uint32(hr))
}

func connectRootFolder() (*iDispatch, *iDispatch, error) {
	svc, hr := coCreateTaskScheduler()
	if hr < 0 {
		return nil, nil, formatCOMError("CoCreateInstance", hr, 0)
	}
	empty := comVariant{vt: vtEmpty}
	res, hr, wCode := svc.invoke("Connect", dispatchMethod, empty, empty, empty, empty)
	variantClear(&res)
	if hr < 0 {
		svc.release()
		return nil, nil, formatCOMError("Connect", hr, wCode)
	}

	rootVar, err := newBSTRVariant(`\`)
	if err != nil {
		svc.release()
		return nil, nil, err
	}
	defer variantClear(&rootVar)

	folderRes, hr, wCode := svc.invoke("GetFolder", dispatchMethod, rootVar)
	defer variantClear(&folderRes)
	if hr < 0 {
		svc.release()
		return nil, nil, formatCOMError("GetFolder", hr, wCode)
	}
	folder, err := folderRes.takeDispatch()
	if err != nil {
		svc.release()
		return nil, nil, err
	}
	return svc, folder, nil
}

func getRegisteredTask(folder *iDispatch, name string) (*iDispatch, error) {
	nameVar, err := newBSTRVariant(name)
	if err != nil {
		return nil, err
	}
	defer variantClear(&nameVar)

	res, hr, wCode := folder.invoke("GetTask", dispatchMethod, nameVar)
	defer variantClear(&res)
	if hr == hrFileNotFound || hr == hrPathNotFound {
		return nil, errTaskNotFound
	}
	if hr < 0 {
		return nil, formatCOMError("GetTask", hr, wCode)
	}
	return res.takeDispatch()
}

func readRegisteredTaskXML(task *iDispatch) (string, error) {
	res, hr, wCode := task.invoke("Xml", dispatchPropertyGet)
	defer variantClear(&res)
	if hr < 0 {
		return "", formatCOMError("Xml", hr, wCode)
	}
	raw, err := res.readBSTR(maxTaskXMLUTF16Units)
	if err != nil {
		return "", err
	}
	normalized := normalizeTaskXML(raw)
	if len(normalized) > maxTaskXMLBytes {
		return "", errors.New("oversized login task")
	}
	return normalized, nil
}

func readRegisteredTaskState(task *iDispatch) (taskStatus, error) {
	res, hr, wCode := task.invoke("State", dispatchPropertyGet)
	defer variantClear(&res)
	if hr < 0 {
		return "", formatCOMError("State", hr, wCode)
	}
	stateVal, err := res.readInt32()
	if err != nil {
		return "", err
	}
	switch stateVal {
	case 1:
		return taskDisabled, nil
	case 3:
		return taskReady, nil
	case 4:
		return taskRunning, nil
	default:
		return "", errTaskStateChanging
	}
}

func runRegisteredTask(task *iDispatch) error {
	empty := comVariant{vt: vtEmpty}
	res, hr, wCode := task.invoke("Run", dispatchMethod, empty)
	// Releases the returned IRunningTask IDispatch if present.
	variantClear(&res)
	if hr < 0 {
		return formatCOMError("Run", hr, wCode)
	}
	return nil
}

func deleteRegisteredTask(folder *iDispatch, name string) error {
	nameVar, err := newBSTRVariant(name)
	if err != nil {
		return err
	}
	defer variantClear(&nameVar)
	flagsVar := comVariant{vt: vtI4, val: 0}
	res, hr, wCode := folder.invoke("DeleteTask", dispatchMethod, nameVar, flagsVar)
	variantClear(&res)
	if hr == hrFileNotFound || hr == hrPathNotFound {
		return errTaskNotFound
	}
	if hr < 0 {
		return formatCOMError("DeleteTask", hr, wCode)
	}
	return nil
}

type comReply struct {
	xml    string
	exists bool
	state  taskStatus
	err    error
}

type comRequest struct {
	ctx     context.Context
	mutated *atomic.Bool
	fn      func(ctx context.Context, mutated *atomic.Bool) comReply
	reply   chan comReply
}

// comWorker serializes Task Scheduler COM calls on a single lazy-started,
// OS-thread-locked MTA goroutine so COM apartment lifetime is well-defined
// and timeouts never spawn unbounded replacement threads.
type comWorker struct {
	startOnce sync.Once
	closeOnce sync.Once

	ready   chan struct{}
	stop    chan struct{}
	done    chan struct{}
	reqs    chan comRequest
	initErr error
}

func newCOMWorker() *comWorker {
	return &comWorker{
		ready: make(chan struct{}),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
		reqs:  make(chan comRequest, comWorkerQueueCap),
	}
}

func (w *comWorker) ensureStarted() {
	w.startOnce.Do(func() {
		go w.loop()
	})
}

func (w *comWorker) loop() {
	defer close(w.done)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr := coInitializeEx(coinitMultithreaded)
	if hr != sOK && hr != sFalse {
		w.initErr = formatCOMError("CoInitializeEx", hr, 0)
		close(w.ready)
		return
	}
	defer coUninitialize()
	close(w.ready)

	for {
		select {
		case <-w.stop:
			return
		case req := <-w.reqs:
			if err := req.ctx.Err(); err != nil {
				req.reply <- comReply{err: err}
				continue
			}
			req.reply <- req.fn(req.ctx, req.mutated)
		}
	}
}

func (w *comWorker) close() {
	w.closeOnce.Do(func() {
		close(w.stop)
	})
}

func (w *comWorker) submit(ctx context.Context, isMutation bool, fn func(ctx context.Context, mutated *atomic.Bool) comReply) comReply {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return comReply{err: err}
	}
	w.ensureStarted()

	select {
	case <-w.ready:
	case <-w.stop:
		return comReply{err: errSchedulerUnavailable}
	case <-ctx.Done():
		return comReply{err: ctx.Err()}
	}
	if w.initErr != nil {
		return comReply{err: w.initErr}
	}

	var mutated *atomic.Bool
	if isMutation {
		mutated = &atomic.Bool{}
	}
	req := comRequest{
		ctx:     ctx,
		mutated: mutated,
		fn:      fn,
		reply:   make(chan comReply, 1),
	}

	select {
	case w.reqs <- req:
	case <-w.stop:
		return comReply{err: errSchedulerUnavailable}
	case <-ctx.Done():
		return comReply{err: ctx.Err()}
	}

	select {
	case res := <-req.reply:
		return res
	case <-w.done:
		return comReply{err: errSchedulerUnavailable}
	case <-ctx.Done():
		if mutated != nil && mutated.Load() {
			return comReply{err: fmt.Errorf("Windows Task Scheduler mutation outcome is indeterminate after context cancellation: %w", ctx.Err())}
		}
		return comReply{err: ctx.Err()}
	}
}

var sharedCOMWorker = newCOMWorker()

type comTaskScheduler struct {
	runner CommandRunner
	worker *comWorker
}

func newCOMTaskScheduler(runner CommandRunner) *comTaskScheduler {
	if runner == nil {
		runner = execCommandRunner{}
	}
	return &comTaskScheduler{
		runner: runner,
		worker: sharedCOMWorker,
	}
}

func (s *comTaskScheduler) QueryXML(ctx context.Context, name string) (string, bool, error) {
	rep := s.worker.submit(ctx, false, func(ctx context.Context, _ *atomic.Bool) comReply {
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		svc, folder, err := connectRootFolder()
		if err != nil {
			return comReply{err: err}
		}
		defer svc.release()
		defer folder.release()

		task, err := getRegisteredTask(folder, name)
		if err != nil {
			if errors.Is(err, errTaskNotFound) {
				return comReply{exists: false}
			}
			return comReply{err: err}
		}
		defer task.release()

		xmlText, err := readRegisteredTaskXML(task)
		if err != nil {
			return comReply{err: err}
		}
		return comReply{xml: xmlText, exists: true}
	})
	return rep.xml, rep.exists, rep.err
}

func (s *comTaskScheduler) QueryState(ctx context.Context, name string) (taskStatus, error) {
	rep := s.worker.submit(ctx, false, func(ctx context.Context, _ *atomic.Bool) comReply {
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		svc, folder, err := connectRootFolder()
		if err != nil {
			return comReply{err: err}
		}
		defer svc.release()
		defer folder.release()

		task, err := getRegisteredTask(folder, name)
		if err != nil {
			if errors.Is(err, errTaskNotFound) {
				return comReply{state: taskMissing}
			}
			return comReply{err: err}
		}
		defer task.release()

		state, err := readRegisteredTaskState(task)
		if err != nil {
			return comReply{err: err}
		}
		return comReply{state: state}
	})
	return rep.state, rep.err
}

// RunChecked verifies the live task XML fingerprint inside the same serialized
// COM request before invoking Run on that exact IRegisteredTask instance.
func (s *comTaskScheduler) RunChecked(ctx context.Context, name, expectedFingerprint string) error {
	if expectedFingerprint == "" {
		return errTaskFingerprintChanged
	}
	rep := s.worker.submit(ctx, true, func(ctx context.Context, mutated *atomic.Bool) comReply {
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		svc, folder, err := connectRootFolder()
		if err != nil {
			return comReply{err: err}
		}
		defer svc.release()
		defer folder.release()

		task, err := getRegisteredTask(folder, name)
		if err != nil {
			return comReply{err: err}
		}
		defer task.release()

		xmlText, err := readRegisteredTaskXML(task)
		if err != nil {
			return comReply{err: err}
		}
		if taskXMLFingerprint(xmlText) != expectedFingerprint {
			return comReply{err: errTaskFingerprintChanged}
		}
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		mutated.Store(true)
		if err := runRegisteredTask(task); err != nil {
			return comReply{err: err}
		}
		return comReply{}
	})
	return rep.err
}

// DeleteChecked verifies the live task XML fingerprint inside the same
// serialized COM request before calling ITaskFolder.DeleteTask(name, 0).
// Note: Task Scheduler's DeleteTask API is name-based rather than handle-based,
// so this prevents in-process races but cannot eliminate cross-process TOCTOU
// between XML inspection and DeleteTask.
func (s *comTaskScheduler) DeleteChecked(ctx context.Context, name, expectedFingerprint string) error {
	if expectedFingerprint == "" {
		return errTaskFingerprintChanged
	}
	rep := s.worker.submit(ctx, true, func(ctx context.Context, mutated *atomic.Bool) comReply {
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		svc, folder, err := connectRootFolder()
		if err != nil {
			return comReply{err: err}
		}
		defer svc.release()
		defer folder.release()

		task, err := getRegisteredTask(folder, name)
		if err != nil {
			return comReply{err: err}
		}
		defer task.release()

		xmlText, err := readRegisteredTaskXML(task)
		if err != nil {
			return comReply{err: err}
		}
		if taskXMLFingerprint(xmlText) != expectedFingerprint {
			return comReply{err: errTaskFingerprintChanged}
		}
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		mutated.Store(true)
		if err := deleteRegisteredTask(folder, name); err != nil {
			return comReply{err: err}
		}
		return comReply{}
	})
	return rep.err
}

// Run starts an already-created task by name (used by ModeStart immediately
// after CreateXML registers the task).
func (s *comTaskScheduler) Run(ctx context.Context, name string) error {
	rep := s.worker.submit(ctx, true, func(ctx context.Context, mutated *atomic.Bool) comReply {
		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		svc, folder, err := connectRootFolder()
		if err != nil {
			return comReply{err: err}
		}
		defer svc.release()
		defer folder.release()

		task, err := getRegisteredTask(folder, name)
		if err != nil {
			return comReply{err: err}
		}
		defer task.release()

		if err := ctx.Err(); err != nil {
			return comReply{err: err}
		}
		mutated.Store(true)
		if err := runRegisteredTask(task); err != nil {
			return comReply{err: err}
		}
		return comReply{}
	})
	return rep.err
}

// CreateXML registers the UTF-16 task definition using the absolute system
// schtasks.exe path (never a PATH-resolved bare executable name).
func (s *comTaskScheduler) CreateXML(ctx context.Context, name, xmlPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("resolve Windows system directory: %w", err)
	}
	cmd := filepath.Join(systemDir, "schtasks.exe")
	res := s.runner.Run(ctx, cmd, "/Create", "/TN", name, "/XML", xmlPath, "/F")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("schtasks /Create", res)
	}
	return nil
}
