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
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	defaultReplayCompactThreshold       = 1024
	maxReplayFileBytes            int64 = 64 << 20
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
	compactFn        func(string) error
	writeFn          func(*os.File, []byte) (int, error)
	syncFn           func(*os.File) error
	replaceFn        func(string, string) error
	truncatePathFn   func(string, int64) error
}

// replayGuard validates full-ClientHello-bound stealth knocks and persists seen
// nonces across restarts to reject replay attacks.
type replayGuard struct {
	psk              []byte
	now              func() time.Time
	filePath         string
	compactThreshold int
	slog             *slog.Logger
	compactFn        func(string) error
	writeFn          func(*os.File, []byte) (int, error)
	syncFn           func(*os.File) error
	replaceFn        func(string, string) error
	truncatePathFn   func(string, int64) error

	mu       sync.Mutex
	seen     map[[12]byte]int64
	inFlight map[[12]byte]int64
	batch    []*persistReq
	closed   bool

	// Owned exclusively by persistLoop once started (and initReplayFile before
	// persistLoop starts, and Close() after rg.wg.Wait()).
	file           *os.File
	pendingDirSync bool
	needsRecovery  bool
	appendedCount  int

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
		truncatePathFn = securefile.TruncateRegularFileNoFollow
	}
	rg := &replayGuard{
		psk:              psk,
		now:              nowFn,
		filePath:         opts.ReplayFile,
		compactThreshold: threshold,
		slog:             opts.Slog,
		compactFn:        opts.compactFn,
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
		f, err := rg.initReplayFile(opts.ReplayFile)
		if err != nil {
			return nil, err
		}
		rg.file = f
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

		if err := rg.compactAndReopen(snapshot); err != nil && rg.slog != nil {
			rg.slog.Warn("[server] replay log compaction failed", "path", rg.filePath, "err", err.Error())
		}
	}
}

func (rg *replayGuard) recoverFailedBatchWrite(hasPreOffset bool, preOffset int64, logLabel string) {
	needsCompaction := !hasPreOffset
	if hasPreOffset {
		if terr := rg.file.Truncate(preOffset); terr != nil {
			_ = rg.file.Close()
			rg.file = nil
			if ferr := rg.truncatePathFn(rg.filePath, preOffset); ferr != nil {
				if rg.slog != nil {
					rg.slog.Warn("[server] truncate partial replay "+logLabel+" failed", "path", rg.filePath, "err", ferr.Error())
				}
				needsCompaction = true
			}
		}
	}
	if needsCompaction {
		_ = rg.recoverByCompaction()
	}
}

func (rg *replayGuard) recoverByCompaction() error {
	if rg.file != nil {
		_ = rg.file.Close()
		rg.file = nil
	}
	rg.mu.Lock()
	snapshot := rg.snapshotSeenLocked()
	rg.mu.Unlock()
	if err := rg.compactAndReopen(snapshot); err != nil {
		rg.needsRecovery = true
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
	if rg.needsRecovery {
		if err := rg.recoverByCompaction(); err != nil {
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
	f, err := securefile.OpenOwnerOnlyAppendFile(rg.filePath)
	if err != nil {
		if rg.slog != nil {
			rg.slog.Warn("[server] reopen replay file failed", "path", rg.filePath, "err", err.Error())
		}
		return err
	}
	rg.file = f
	return nil
}

func (rg *replayGuard) initReplayFile(path string) (*os.File, error) {
	raw, err := securefile.ReadRegularWritableFileNoFollow(path, maxReplayFileBytes)
	if err == nil {
		cutoff := rg.now().Unix() - int64((2*proto.KnockSkew)/time.Second)
		if err := rg.loadReplayLines(raw, cutoff); err != nil {
			return nil, fmt.Errorf("parse replay file %q: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open replay file %q: %w", path, err)
	}

	if err := rg.compactReplayFile(path, rg.seen, securefile.ReplaceFileDurable); err != nil {
		return nil, err
	}
	f, err := securefile.OpenOwnerOnlyAppendFile(path)
	if err != nil {
		return nil, fmt.Errorf("open replay file %q: %w", path, err)
	}
	return f, nil
}

func (rg *replayGuard) loadReplayLines(raw []byte, cutoff int64) error {
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimRight(line, "\r")
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	for i, line := range lines {
		nonce, seenAt, err := parseReplayLine(line)
		if err != nil {
			// Tolerate a truncated trailing line left by an unclean shutdown.
			if i == len(lines)-1 {
				break
			}
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		if seenAt >= cutoff {
			rg.seen[nonce] = seenAt
		}
	}
	return nil
}

func parseReplayLine(line string) ([12]byte, int64, error) {
	var nonce [12]byte
	fields := strings.Fields(line)
	if len(fields) != 2 || len(fields[0]) != 24 {
		return nonce, 0, errors.New("malformed replay entry")
	}
	rawNonce, err := hex.DecodeString(fields[0])
	if err != nil || len(rawNonce) != 12 {
		return nonce, 0, errors.New("invalid replay nonce")
	}
	seenAt, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return nonce, 0, errors.New("invalid replay timestamp")
	}
	copy(nonce[:], rawNonce)
	return nonce, seenAt, nil
}

func (rg *replayGuard) snapshotSeenLocked() map[[12]byte]int64 {
	snap := make(map[[12]byte]int64, len(rg.seen))
	for k, v := range rg.seen {
		snap[k] = v
	}
	return snap
}

func (rg *replayGuard) compactReplayFile(path string, snapshot map[[12]byte]int64, replaceFn func(string, string) error) error {
	var buf bytes.Buffer
	buf.Grow(len(snapshot) * 36)
	for nonce, seenAt := range snapshot {
		fmt.Fprintf(&buf, "%x %d\n", nonce[:], seenAt)
	}
	tmpName, err := securefile.StageFile(securefile.RawParentDir(path), ".rdp-broker-replay-*", buf.Bytes(), 0o600)
	if err != nil {
		return err
	}
	if rg.file != nil {
		_ = rg.file.Close()
		rg.file = nil
	}
	if err := replaceFn(tmpName, path); err != nil {
		rg.pendingDirSync = true
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace replay file %q: %w", path, err)
	}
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

func (rg *replayGuard) compactAndReopen(snapshot map[[12]byte]int64) error {
	if rg.filePath == "" {
		return nil
	}
	if rg.compactFn != nil {
		if rg.file != nil {
			_ = rg.file.Close()
			rg.file = nil
		}
		if err := rg.compactFn(rg.filePath); err != nil {
			return err
		}
	} else {
		if err := rg.compactReplayFile(rg.filePath, snapshot, rg.replaceFn); err != nil {
			return err
		}
	}
	if rg.file != nil {
		return nil
	}
	f, err := securefile.OpenOwnerOnlyAppendFile(rg.filePath)
	if err != nil {
		return fmt.Errorf("reopen replay file %q: %w", rg.filePath, err)
	}
	rg.file = f
	return nil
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
