package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	defaultReplayCompactThreshold       = 1024
	maxReplayFileBytes            int64 = 64 << 20
	maxReplayLineBytes                  = 256
)

var errReplayGuardClosed = errors.New("replay guard closed")

type persistReq struct {
	key     [12]byte
	nowUnix int64
	done    chan error
}

type replayGuardOptions struct {
	ReplayFile       string
	Now              func() time.Time
	CompactThreshold int
	Slog             *slog.Logger
	writeFn          func(*os.File, []byte) (int, error)
	syncFn           func(*os.File) error
	replaceFn        func(string, string) error
	truncatePathFn   func(*os.File, string, int64) error
}

// replayGuard validates full-ClientHello-bound stealth knocks and persists seen
// nonces across restarts to reject replay attacks.
type replayGuard struct {
	psk              []byte
	now              func() time.Time
	filePath         string
	compactThreshold int
	slog             *slog.Logger
	writeFn          func(*os.File, []byte) (int, error)
	syncFn           func(*os.File) error
	replaceFn        func(string, string) error
	truncatePathFn   func(*os.File, string, int64) error

	mu       sync.Mutex
	seen     map[[12]byte]int64
	inFlight map[[12]byte]int64
	batch    []*persistReq
	closed   bool

	// Owned exclusively by persistLoop once started (and initReplayFile before
	// persistLoop starts, and Close() after rg.wg.Wait()).
	file            *os.File
	fileInfo        os.FileInfo // Retained when the append handle is closed for recovery.
	lock            *securefile.FileLock
	pendingDirSync  bool
	needsRecovery   bool
	persistFatalErr error
	appendedCount   int

	wake chan struct{}
	stop chan struct{}
	once sync.Once
	wg   sync.WaitGroup
}

func newReplayGuard(psk []byte, opts replayGuardOptions) (*replayGuard, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	threshold := opts.CompactThreshold
	if threshold <= 0 {
		threshold = defaultReplayCompactThreshold
	}
	writeFn := opts.writeFn
	if writeFn == nil {
		writeFn = (*os.File).Write
	}
	syncFn := opts.syncFn
	if syncFn == nil {
		syncFn = (*os.File).Sync
	}
	replaceFn := opts.replaceFn
	if replaceFn == nil {
		replaceFn = securefile.ReplaceFileDurable
	}
	truncatePathFn := opts.truncatePathFn
	if truncatePathFn == nil {
		truncatePathFn = securefile.TruncateOpenFileNoFollow
	}
	rg := &replayGuard{
		psk:              psk,
		now:              nowFn,
		filePath:         opts.ReplayFile,
		compactThreshold: threshold,
		slog:             opts.Slog,
		writeFn:          writeFn,
		syncFn:           syncFn,
		replaceFn:        replaceFn,
		truncatePathFn:   truncatePathFn,
		seen:             make(map[[12]byte]int64),
		inFlight:         make(map[[12]byte]int64),
		wake:             make(chan struct{}, 1),
		stop:             make(chan struct{}),
	}
	if opts.ReplayFile != "" {
		if err := rg.initReplayFile(opts.ReplayFile); err != nil {
			return nil, err
		}
		rg.wg.Add(1)
		go func() {
			defer rg.wg.Done()
			rg.persistLoop()
		}()
	}
	rg.wg.Add(1)
	go func() {
		defer rg.wg.Done()
		rg.cleanupLoop()
	}()
	return rg, nil
}

func (rg *replayGuard) Close() {
	rg.once.Do(func() {
		rg.mu.Lock()
		rg.closed = true
		pending := rg.batch
		rg.batch = nil
		for _, req := range pending {
			delete(rg.inFlight, req.key)
			req.done <- errReplayGuardClosed
		}
		rg.mu.Unlock()
		close(rg.stop)
		rg.wg.Wait()
		if rg.file != nil {
			_ = rg.file.Close()
			rg.file = nil
		}
		if rg.lock != nil {
			_ = rg.lock.ReleaseWithoutRemove()
			rg.lock = nil
		}
	})
}

type knockOutcome uint8

const (
	knockOK knockOutcome = iota
	knockInvalidHMAC
	knockClockSkew
	knockReplay
	knockPersistError
)

func (o knockOutcome) String() string {
	switch o {
	case knockOK:
		return "ok"
	case knockInvalidHMAC:
		return "invalid_hmac"
	case knockClockSkew:
		return "clock_skew"
	case knockReplay:
		return "replay"
	case knockPersistError:
		return "persist_error"
	default:
		return "invalid_hmac"
	}
}

func (rg *replayGuard) Verify(helloHandshake []byte) bool {
	return rg.VerifyDetailed(helloHandshake) == knockOK
}

func (rg *replayGuard) VerifyDetailed(helloHandshake []byte) knockOutcome {
	now := rg.now()
	key, res := proto.VerifyKnockDetailed(rg.psk, helloHandshake, now)
	switch res {
	case proto.KnockOK:
	case proto.KnockClockSkew:
		return knockClockSkew
	default:
		return knockInvalidHMAC
	}

	nowUnix := now.Unix()
	rg.mu.Lock()
	if rg.closed {
		rg.mu.Unlock()
		return knockPersistError
	}
	if _, exists := rg.seen[key]; exists {
		rg.mu.Unlock()
		return knockReplay
	}
	if rg.filePath == "" {
		rg.seen[key] = nowUnix
		rg.mu.Unlock()
		return knockOK
	}
	if _, inflight := rg.inFlight[key]; inflight {
		rg.mu.Unlock()
		return knockReplay
	}
	rg.inFlight[key] = nowUnix
	req := &persistReq{
		key:     key,
		nowUnix: nowUnix,
		done:    make(chan error, 1),
	}
	rg.batch = append(rg.batch, req)
	rg.mu.Unlock()

	select {
	case rg.wake <- struct{}{}:
	default:
	}

	if err := <-req.done; err != nil {
		return knockPersistError
	}
	return knockOK
}

func (rg *replayGuard) persistLoop() {
	for {
		batch := rg.drainBatch()
		if len(batch) == 0 {
			select {
			case <-rg.stop:
				return
			case <-rg.wake:
				continue
			}
		}
		rg.processBatch(batch)
	}
}

func (rg *replayGuard) drainBatch() []*persistReq {
	rg.mu.Lock()
	batch := rg.batch
	rg.batch = nil
	rg.mu.Unlock()
	return batch
}

func (rg *replayGuard) processBatch(batch []*persistReq) {
	if err := rg.ensureAppendFile(); err != nil {
		rg.failBatch(batch, err)
		return
	}

	var buf bytes.Buffer
	buf.Grow(len(batch) * 36)
	for _, req := range batch {
		fmt.Fprintf(&buf, "%x %d\n", req.key[:], req.nowUnix)
	}
	var preOffset int64
	hasPreOffset := false
	if preInfo, statErr := rg.file.Stat(); statErr == nil {
		preOffset = preInfo.Size()
		hasPreOffset = true
	}
	n, err := rg.writeFn(rg.file, buf.Bytes())
	if err == nil && n != buf.Len() {
		err = io.ErrShortWrite
	}
	if err != nil {
		rg.recoverFailedBatchWrite(hasPreOffset, preOffset, "write")
		rg.failBatch(batch, err)
		return
	}
	if err := rg.syncFn(rg.file); err != nil {
		rg.recoverFailedBatchWrite(hasPreOffset, preOffset, "sync")
		rg.failBatch(batch, err)
		return
	}

	maxNowUnix := batch[0].nowUnix
	rg.mu.Lock()
	for _, req := range batch {
		delete(rg.inFlight, req.key)
		rg.seen[req.key] = req.nowUnix
		if req.nowUnix > maxNowUnix {
			maxNowUnix = req.nowUnix
		}
	}
	rg.mu.Unlock()

	for _, req := range batch {
		req.done <- nil
	}

	rg.appendedCount += len(batch)
	if rg.appendedCount >= rg.compactThreshold {
		rg.appendedCount = 0
		rg.mu.Lock()
		rg.pruneExpiredLocked(maxNowUnix)
		snapshot := rg.snapshotSeenLocked()
		rg.mu.Unlock()

		if err := rg.compactAndReopen(snapshot, rg.fileInfo); err != nil && rg.slog != nil {
			rg.slog.Warn("[server] replay log compaction failed", "path", rg.filePath, "err", err.Error())
		}
	}
}

func (rg *replayGuard) recoverFailedBatchWrite(hasPreOffset bool, preOffset int64, logLabel string) {
	needsCompaction := !hasPreOffset
	if hasPreOffset {
		if ferr := rg.truncatePathFn(rg.file, rg.filePath, preOffset); ferr != nil {
			if rg.file != nil {
				_ = rg.file.Close()
				rg.file = nil
			}
			if errors.Is(ferr, securefile.ErrFileIdentityChanged) || errors.Is(ferr, securefile.ErrSymlink) || errors.Is(ferr, os.ErrPermission) {
				rg.haltReplayPersistence(ferr)
				return
			}
			if rg.slog != nil {
				rg.slog.Warn("[server] truncate partial replay "+logLabel+" failed", "path", rg.filePath, "err", ferr.Error())
			}
			needsCompaction = true
		}
	}
	if needsCompaction {
		_ = rg.recoverByCompaction(rg.fileInfo)
	}
}

func (rg *replayGuard) recoverByCompaction(expected os.FileInfo) error {
	rg.mu.Lock()
	snapshot := rg.snapshotSeenLocked()
	rg.mu.Unlock()
	if err := rg.compactAndReopen(snapshot, expected); err != nil {
		rg.needsRecovery = rg.persistFatalErr == nil
		if rg.slog != nil {
			rg.slog.Warn("[server] replay log recovery compaction failed", "path", rg.filePath, "err", err.Error())
		}
		return err
	}
	rg.needsRecovery = false
	return nil
}

func (rg *replayGuard) failBatch(batch []*persistReq, err error) {
	rg.mu.Lock()
	for _, req := range batch {
		delete(rg.inFlight, req.key)
	}
	rg.mu.Unlock()
	for _, req := range batch {
		req.done <- err
	}
}

func (rg *replayGuard) ensureAppendFile() error {
	if rg.persistFatalErr != nil {
		return rg.persistFatalErr
	}
	if rg.needsRecovery {
		if err := rg.recoverByCompaction(rg.fileInfo); err != nil {
			return err
		}
	}
	if rg.file != nil {
		return nil
	}
	if rg.pendingDirSync {
		if err := securefile.SyncDir(securefile.RawParentDir(rg.filePath)); err != nil {
			if rg.slog != nil {
				rg.slog.Warn("[server] sync replay dir failed", "path", rg.filePath, "err", err.Error())
			}
			return err
		}
		rg.pendingDirSync = false
	}
	return rg.openReplayAppend()
}

func (rg *replayGuard) openReplayAppend() error {
	if rg.fileInfo == nil {
		return rg.haltReplayPersistence(fmt.Errorf("missing replay file identity: %w", securefile.ErrFileIdentityChanged))
	}
	if err := verifyReplayPath(rg.filePath, rg.fileInfo); err != nil {
		return rg.haltReplayPersistence(err)
	}
	f, err := securefile.OpenOwnerOnlyAppendFile(rg.filePath)
	if err != nil {
		if rg.slog != nil {
			rg.slog.Warn("[server] reopen replay file failed", "path", rg.filePath, "err", err.Error())
		}
		return err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(rg.fileInfo, info) {
		_ = f.Close()
		return rg.haltReplayPersistence(fmt.Errorf("verify replay append identity: %w", errors.Join(securefile.ErrFileIdentityChanged, err)))
	}
	rg.file, rg.fileInfo = f, info
	return nil
}

func (rg *replayGuard) initReplayFile(path string) error {
	if _, verr := securefile.ValidateExistingSafeDir(securefile.RawParentDir(path)); verr != nil {
		return fmt.Errorf("unsafe replay directory for %q: %w", path, verr)
	}
	if _, _, lerr := securefile.StatRegularFileNoFollow(path); lerr != nil {
		return fmt.Errorf("open replay file %q: %w", path, lerr)
	}

	lock, err := securefile.AcquireFileLock(path + ".lock")
	if err != nil {
		return fmt.Errorf("lock replay file %q: %w", path, err)
	}
	if same, serr := lock.SameTarget(path); serr != nil {
		_ = lock.ReleaseWithoutRemove()
		return fmt.Errorf("verify replay lock identity for %q: %w", path, serr)
	} else if same {
		_ = lock.ReleaseWithoutRemove()
		return fmt.Errorf("replay path %q aliases reserved replay lock", path)
	}
	releaseLockOnErr := true
	rg.lock = lock
	defer func() {
		if releaseLockOnErr && rg.lock != nil {
			_ = rg.lock.ReleaseWithoutRemove()
			rg.lock = nil
		}
	}()

	expected, err := replayPathInfo(path)
	if err != nil {
		return err
	}
	if expected != nil {
		raw, err := securefile.ReadRegularWritableFileNoFollow(path, maxReplayFileBytes)
		if err != nil {
			return fmt.Errorf("open replay file %q: %w", path, err)
		}
		cutoff := rg.now().Unix() - int64((2*proto.KnockSkew)/time.Second)
		if err := rg.loadReplayLines(raw, cutoff); err != nil {
			return fmt.Errorf("parse replay file %q: %w", path, err)
		}
	}

	if err := rg.compactReplayFile(path, rg.seen, expected, securefile.ReplaceFileDurable); err != nil {
		return err
	}
	if err := rg.openReplayAppend(); err != nil {
		return err
	}
	releaseLockOnErr = false
	return nil
}

func (rg *replayGuard) loadReplayLines(raw []byte, cutoff int64) error {
	if len(raw) == 0 {
		return nil
	}
	rem := raw
	lineNum := 1
	for {
		idx := bytes.IndexByte(rem, '\n')
		if idx < 0 {
			break
		}
		lineBytes := rem[:idx]
		rem = rem[idx+1:]
		if len(lineBytes) > maxReplayLineBytes {
			return fmt.Errorf("line %d: replay entry exceeds max length", lineNum)
		}
		line := bytes.TrimRight(lineBytes, "\r")
		if len(line) == 0 {
			return fmt.Errorf("line %d: empty replay entry", lineNum)
		}
		nonce, seenAt, err := parseReplayLine(line)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
		if seenAt >= cutoff {
			rg.seen[nonce] = seenAt
		}
		lineNum++
	}
	if len(rem) > 0 {
		if len(rem) > maxReplayLineBytes {
			return fmt.Errorf("line %d: replay entry exceeds max length", lineNum)
		}
		// Tolerate only a genuinely unterminated final record (torn write).
		line := bytes.TrimSuffix(rem, []byte("\r"))
		if !isTornReplayPrefix(line) {
			return fmt.Errorf("line %d: malformed trailing replay entry", lineNum)
		}
		if nonce, seenAt, err := parseReplayLine(line); err == nil && seenAt >= cutoff {
			rg.seen[nonce] = seenAt
		}
	}
	return nil
}

func isTornReplayPrefix(line []byte) bool {
	if len(line) == 0 {
		return false
	}
	const nonceHexLen = 24
	noncePart, tsPart, hasSpace := bytes.Cut(line, []byte(" "))
	if !hasSpace {
		if len(noncePart) == 0 || len(noncePart) > nonceHexLen {
			return false
		}
		return isASCIIHex(noncePart)
	}
	if len(noncePart) != nonceHexLen || !isASCIIHex(noncePart) {
		return false
	}
	if len(tsPart) > 0 {
		if len(tsPart) > 1 && tsPart[0] == '0' {
			return false
		}
		for _, b := range tsPart {
			if b < '0' || b > '9' {
				return false
			}
		}
		if _, err := strconv.ParseInt(string(tsPart), 10, 64); err != nil {
			return false
		}
	}
	return true
}

func isASCIIHex(b []byte) bool {
	for _, c := range b {
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func parseReplayLine(line []byte) ([12]byte, int64, error) {
	var nonce [12]byte
	nonceHex, timestamp, ok := bytes.Cut(line, []byte(" "))
	if !ok || len(nonceHex) != hex.EncodedLen(len(nonce)) {
		return nonce, 0, errors.New("malformed replay entry")
	}
	if _, err := hex.Decode(nonce[:], nonceHex); err != nil {
		return nonce, 0, errors.New("invalid replay nonce")
	}
	seenAt, err := strconv.ParseInt(string(timestamp), 10, 64)
	if err != nil {
		return nonce, 0, errors.New("invalid replay timestamp")
	}
	return nonce, seenAt, nil
}

func (rg *replayGuard) snapshotSeenLocked() map[[12]byte]int64 {
	snap := make(map[[12]byte]int64, len(rg.seen))
	for k, v := range rg.seen {
		snap[k] = v
	}
	return snap
}

func replayPathInfo(path string) (os.FileInfo, error) {
	info, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil || !exists {
		return nil, err
	}
	// On Windows, SameFile resolves and caches the file ID for path-based
	// FileInfo. Resolve it while this pathname still identifies this file.
	if !os.SameFile(info, info) {
		return nil, fmt.Errorf("cannot determine replay file identity for %q: %w", path, securefile.ErrFileIdentityChanged)
	}
	return info, nil
}

func verifyReplayPath(path string, expected os.FileInfo) error {
	current, err := replayPathInfo(path)
	if err != nil {
		return fmt.Errorf("verify replay file %q: %w", path, err)
	}
	if (expected == nil && current == nil) || os.SameFile(expected, current) {
		return nil
	}
	return fmt.Errorf("verify replay file %q: %w", path, securefile.ErrFileIdentityChanged)
}

func (rg *replayGuard) haltReplayPersistence(err error) error {
	rg.persistFatalErr = err
	if rg.file != nil {
		_ = rg.file.Close()
		rg.file = nil
	}
	if rg.slog != nil {
		rg.slog.Error("[server] halting replay persistence", "path", rg.filePath, "err", err.Error())
	}
	return err
}

func (rg *replayGuard) compactReplayFile(path string, snapshot map[[12]byte]int64, expected os.FileInfo, replaceFn func(string, string) error) error {
	if _, err := securefile.ValidateExistingSafeDir(securefile.RawParentDir(path)); err != nil {
		return rg.haltReplayPersistence(fmt.Errorf("unsafe replay directory for %q: %w", path, err))
	}
	var buf bytes.Buffer
	buf.Grow(len(snapshot) * 36)
	for nonce, seenAt := range snapshot {
		fmt.Fprintf(&buf, "%x %d\n", nonce[:], seenAt)
	}
	tmpName, err := securefile.StageFile(securefile.RawParentDir(path), ".rdp-broker-replay-*", buf.Bytes(), 0o600)
	if err != nil {
		if identityErr := verifyReplayPath(path, expected); identityErr != nil {
			return rg.haltReplayPersistence(identityErr)
		}
		return err
	}
	defer func() { _ = os.Remove(tmpName) }()
	stagedInfo, err := replayPathInfo(tmpName)
	if err != nil || stagedInfo == nil {
		return rg.haltReplayPersistence(fmt.Errorf("cannot determine staged replay file identity: %w", errors.Join(securefile.ErrFileIdentityChanged, err)))
	}
	if err := verifyReplayPath(path, expected); err != nil {
		return rg.haltReplayPersistence(err)
	}
	if rg.file != nil {
		_ = rg.file.Close()
		rg.file = nil
	}
	if err := replaceFn(tmpName, path); err != nil {
		rg.pendingDirSync = true
		// A durability failure may be reported after rename has committed.
		current, statErr := replayPathInfo(path)
		switch {
		case statErr == nil && os.SameFile(stagedInfo, current):
			rg.fileInfo = stagedInfo
		case statErr == nil && ((expected == nil && current == nil) || os.SameFile(expected, current)):
			// Replacement did not commit. Retain the previous identity.
		default:
			return rg.haltReplayPersistence(fmt.Errorf("verify replay file %q after failed replace: %w", path,
				errors.Join(securefile.ErrFileIdentityChanged, statErr, err)))
		}
		return fmt.Errorf("replace replay file %q: %w", path, err)
	}
	rg.fileInfo = stagedInfo
	rg.pendingDirSync = false
	return nil
}

func (rg *replayGuard) pruneExpiredLocked(nowUnix int64) {
	cutoff := nowUnix - int64((2*proto.KnockSkew)/time.Second)
	for k, v := range rg.seen {
		if v < cutoff {
			delete(rg.seen, k)
		}
	}
}

func (rg *replayGuard) compactAndReopen(snapshot map[[12]byte]int64, expected os.FileInfo) error {
	if expected == nil {
		return rg.haltReplayPersistence(fmt.Errorf("missing replay file identity: %w", securefile.ErrFileIdentityChanged))
	}
	if err := rg.compactReplayFile(rg.filePath, snapshot, expected, rg.replaceFn); err != nil {
		return err
	}
	return rg.openReplayAppend()
}

func (rg *replayGuard) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-rg.stop:
			return
		case <-ticker.C:
		}
		rg.mu.Lock()
		rg.pruneExpiredLocked(rg.now().Unix())
		rg.mu.Unlock()
	}
}
