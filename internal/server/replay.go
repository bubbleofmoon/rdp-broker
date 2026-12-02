package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

const defaultReplayCompactThreshold = 1024

type replayGuardOptions struct {
	ReplayFile       string
	Now              func() time.Time
	CompactThreshold int
	Slog             *slog.Logger
	compactFn        func(string) error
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
	mu               sync.Mutex
	seen             map[[12]byte]int64
	file             *os.File
	pendingDirSync   bool
	appendedCount    int
	closed           bool
	stop             chan struct{}
	once             sync.Once
	wg               sync.WaitGroup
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
	rg := &replayGuard{
		psk:              psk,
		now:              nowFn,
		filePath:         opts.ReplayFile,
		compactThreshold: threshold,
		slog:             opts.Slog,
		compactFn:        opts.compactFn,
		seen:             make(map[[12]byte]int64),
		stop:             make(chan struct{}),
	}
	if opts.ReplayFile != "" {
		f, err := rg.initReplayFile(opts.ReplayFile)
		if err != nil {
			return nil, err
		}
		rg.file = f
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
		close(rg.stop)
		rg.mu.Lock()
		rg.closed = true
		if rg.file != nil {
			_ = rg.file.Close()
			rg.file = nil
		}
		rg.mu.Unlock()
	})
	rg.wg.Wait()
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

func (rg *replayGuard) currentTime() time.Time {
	rg.mu.Lock()
	fn := rg.now
	rg.mu.Unlock()
	return fn()
}

func (rg *replayGuard) Verify(helloHandshake []byte) bool {
	return rg.VerifyDetailed(helloHandshake) == knockOK
}

func (rg *replayGuard) VerifyDetailed(helloHandshake []byte) knockOutcome {
	now := rg.currentTime()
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
	defer rg.mu.Unlock()
	if rg.closed {
		return knockPersistError
	}
	if _, exists := rg.seen[key]; exists {
		return knockReplay
	}
	if rg.filePath != "" {
		if rg.file == nil {
			if rg.pendingDirSync {
				if err := syncDir(rawParentDir(rg.filePath)); err != nil {
					if rg.slog != nil {
						rg.slog.Warn("[server] sync replay dir failed", "path", rg.filePath, "err", err.Error())
					}
					return knockPersistError
				}
				rg.pendingDirSync = false
			}
			f, err := os.OpenFile(rg.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				if rg.slog != nil {
					rg.slog.Warn("[server] reopen replay file failed", "path", rg.filePath, "err", err.Error())
				}
				return knockPersistError
			}
			rg.file = f
		}
		if _, err := fmt.Fprintf(rg.file, "%x %d\n", key[:], nowUnix); err != nil {
			return knockPersistError
		}
		if err := rg.file.Sync(); err != nil {
			return knockPersistError
		}
	}
	rg.seen[key] = nowUnix
	if rg.filePath != "" {
		rg.appendedCount++
		if rg.appendedCount >= rg.compactThreshold {
			if err := rg.compactLocked(nowUnix); err != nil && rg.slog != nil {
				rg.slog.Warn("[server] replay log compaction failed", "path", rg.filePath, "err", err.Error())
			}
		}
	}
	return knockOK
}

func (rg *replayGuard) initReplayFile(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err == nil {
		if info.IsDir() {
			return nil, fmt.Errorf("replay file %q is a directory", path)
		}
		rw, err := os.OpenFile(path, os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open replay file %q for write: %w", path, err)
		}
		_ = rw.Close()
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read replay file %q: %w", path, err)
		}
		cutoff := rg.now().Unix() - int64((2*proto.KnockSkew)/time.Second)
		if err := rg.loadReplayLines(raw, cutoff); err != nil {
			return nil, fmt.Errorf("parse replay file %q: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat replay file %q: %w", path, err)
	}

	if err := rg.compactReplayFile(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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

func (rg *replayGuard) compactReplayFile(path string) error {
	var buf bytes.Buffer
	for nonce, seenAt := range rg.seen {
		fmt.Fprintf(&buf, "%x %d\n", nonce[:], seenAt)
	}
	tmpName, err := writeTempFile(rawParentDir(path), ".rdp-broker-replay-*", buf.Bytes(), 0o600)
	if err != nil {
		return err
	}
	if rg.file != nil {
		_ = rg.file.Close()
		rg.file = nil
	}
	if err := replaceFileDurable(tmpName, path); err != nil {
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

func (rg *replayGuard) compactLocked(nowUnix int64) error {
	rg.pruneExpiredLocked(nowUnix)
	rg.appendedCount = 0
	if rg.filePath == "" {
		return nil
	}
	compact := rg.compactReplayFile
	if rg.compactFn != nil {
		compact = rg.compactFn
	}
	if err := compact(rg.filePath); err != nil {
		return err
	}
	if rg.file != nil {
		return nil
	}
	f, err := os.OpenFile(rg.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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
