package server

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	utls "github.com/refraction-networking/utls"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitReplayCondition(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func testClientHelloHandshake(t *testing.T, sni string) []byte {
	t.Helper()
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	uConn := utls.UClient(cSide, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec(sni)
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	return append([]byte(nil), uConn.HandshakeState.Hello.Raw...)
}

func TestReplayGuardRejectsReplay(t *testing.T) {
	psk := []byte("unit-test-psk")
	hello := testClientHelloHandshake(t, "")
	token, err := proto.GenerateKnock(psk, hello)
	if err != nil {
		t.Fatal(err)
	}
	copy(hello[6:38], token)

	rg, err := newReplayGuard(psk, replayGuardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer rg.Close()
	if !rg.Verify(hello) {
		t.Fatal("first use rejected")
	}
	if rg.Verify(hello) {
		t.Fatal("replayed knock accepted")
	}
}

func TestReplayGuardPersistenceCompactionAndCrashTail(t *testing.T) {
	psk := []byte("unit-test-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "rdp-broker-replay.log")

	curNow := time.Unix(1760000000, 0)
	nowFn := func() time.Time { return curNow }

	// 1. Fresh guard creates file with 0600 permissions (on POSIX) and persists accepted knock.
	rg1, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	info, err := os.Stat(replayPath)
	if err != nil {
		rg1.Close()
		t.Fatalf("Stat replay file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		rg1.Close()
		t.Fatalf("replay file mode = %#o, want 0600", info.Mode().Perm())
	}

	hello1 := testClientHelloHandshake(t, "")
	// GenerateKnock uses time.Now(); align rg1's clock when testing live knocks or adjust replay entry directly.
	rgNow, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: filepath.Join(dir, "live.log"),
	})
	if err != nil {
		rg1.Close()
		t.Fatal(err)
	}
	tok1, err := proto.GenerateKnock(psk, hello1)
	if err != nil {
		rgNow.Close()
		rg1.Close()
		t.Fatal(err)
	}
	copy(hello1[6:38], tok1)
	if !rgNow.Verify(hello1) {
		rgNow.Close()
		rg1.Close()
		t.Fatal("fresh knock rejected by rgNow")
	}
	rgNow.Close()
	rg1.Close()

	// Seed replayPath at curNow with one live nonce, one expired entry (61s old),
	// one boundary entry (60s old), and a crash-truncated trailing line.
	liveLine := "aabbccddeeff001122334455 1760000000\n"
	expiredLine := "00112233445566778899aabb 1759999939\n"  // 61s before curNow (>60s cutoff)
	boundaryLine := "112233445566778899aabbcc 1759999940\n" // 60s before curNow (retained)
	corruptTail := "deadbeef1234"                           // truncated mid-write without newline
	combined := liveLine + expiredLine + boundaryLine + corruptTail
	if err := securefile.WriteOwnerOnlyFile(replayPath, []byte(combined)); err != nil {
		t.Fatal(err)
	}

	rg2, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("reopen newReplayGuard: %v", err)
	}
	defer rg2.Close()

	compacted, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(compacted), "00112233445566778899aabb") {
		t.Fatalf("expired entry was not compacted: %q", string(compacted))
	}
	if !strings.Contains(string(compacted), "112233445566778899aabbcc 1759999940") {
		t.Fatalf("60s boundary entry was prematurely compacted: %q", string(compacted))
	}
	if strings.Contains(string(compacted), "deadbeef1234") {
		t.Fatalf("truncated trailing line was not removed on compaction: %q", string(compacted))
	}
	if !strings.Contains(string(compacted), "aabbccddeeff001122334455 1760000000") {
		t.Fatalf("unexpired entry missing after compaction: %q", string(compacted))
	}

	// Verify live restart durability with current wall clock.
	livePath := filepath.Join(dir, "live.log")
	rgRestart, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: livePath})
	if err != nil {
		t.Fatalf("reopen live replay guard: %v", err)
	}
	defer rgRestart.Close()
	if rgRestart.Verify(hello1) {
		t.Fatal("replayed knock accepted after replayGuard restart")
	}

	hello2 := testClientHelloHandshake(t, "")
	tok2, err := proto.GenerateKnock(psk, hello2)
	if err != nil {
		t.Fatal(err)
	}
	copy(hello2[6:38], tok2)
	if !rgRestart.Verify(hello2) {
		t.Fatal("second fresh knock rejected after restart")
	}
}

func TestReplayGuardStartupFailsLoudlyOnBadPath(t *testing.T) {
	psk := []byte("unit-test-psk")

	dir := t.TempDir()
	if rg, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: dir}); err == nil {
		rg.Close()
		t.Fatal("expected error when ReplayFile is a directory")
	}

	missingParent := filepath.Join(dir, "no-such-dir", "replay.log")
	if rg, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: missingParent}); err == nil {
		rg.Close()
		t.Fatal("expected error when ReplayFile parent directory does not exist")
	}
}

func TestReplayGuardCloseJoinsCleanupLoop(t *testing.T) {
	hasCleanupLoop := func() bool {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		return strings.Contains(string(buf[:n]), "replayGuard).cleanupLoop")
	}

	rg, err := newReplayGuard([]byte("join-test-psk"), replayGuardOptions{})
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(time.Second)
	for !hasCleanupLoop() {
		if time.Now().After(deadline) {
			rg.Close()
			t.Fatal("cleanupLoop goroutine never started")
		}
		runtime.Gosched()
	}

	rg.Close()
	if hasCleanupLoop() {
		t.Fatal("replayGuard.Close() returned while cleanupLoop goroutine was still running")
	}
}

func TestReplayGuardVerifyDetailedOutcomes(t *testing.T) {
	psk := []byte("unit-test-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	rg, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatal(err)
	}
	defer rg.Close()

	// 1. ok
	helloOK := testClientHelloHandshake(t, "")
	tokOK, err := proto.GenerateKnock(psk, helloOK)
	if err != nil {
		t.Fatal(err)
	}
	copy(helloOK[6:38], tokOK)
	if got := rg.VerifyDetailed(helloOK); got != knockOK || got.String() != "ok" {
		t.Fatalf("first knock = (%v, %q), want (knockOK, \"ok\")", got, got.String())
	}

	// 2. replay
	if got := rg.VerifyDetailed(helloOK); got != knockReplay || got.String() != "replay" {
		t.Fatalf("replayed knock = (%v, %q), want (knockReplay, \"replay\")", got, got.String())
	}

	// 3. invalid_hmac
	helloBad := testClientHelloHandshake(t, "")
	tokBad, err := proto.GenerateKnock([]byte("wrong-psk"), helloBad)
	if err != nil {
		t.Fatal(err)
	}
	copy(helloBad[6:38], tokBad)
	if got := rg.VerifyDetailed(helloBad); got != knockInvalidHMAC || got.String() != "invalid_hmac" {
		t.Fatalf("bad hmac knock = (%v, %q), want (knockInvalidHMAC, \"invalid_hmac\")", got, got.String())
	}

	// 4. clock_skew (use fixed rg.Now in past/future relative to wall-clock GenerateKnock)
	rgSkew, err := newReplayGuard(psk, replayGuardOptions{
		Now: func() time.Time { return time.Now().Add(2 * time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rgSkew.Close()
	helloSkew := testClientHelloHandshake(t, "")
	tokSkew, err := proto.GenerateKnock(psk, helloSkew)
	if err != nil {
		t.Fatal(err)
	}
	copy(helloSkew[6:38], tokSkew)
	if got := rgSkew.VerifyDetailed(helloSkew); got != knockClockSkew || got.String() != "clock_skew" {
		t.Fatalf("skewed knock = (%v, %q), want (knockClockSkew, \"clock_skew\")", got, got.String())
	}

	// 5. persist_error (close guard so persistence fails closed)
	rg.Close()
	helloPersist := testClientHelloHandshake(t, "")
	tokPersist, err := proto.GenerateKnock(psk, helloPersist)
	if err != nil {
		t.Fatal(err)
	}
	copy(helloPersist[6:38], tokPersist)
	if got := rg.VerifyDetailed(helloPersist); got != knockPersistError || got.String() != "persist_error" {
		t.Fatalf("persist failure knock = (%v, %q), want (knockPersistError, \"persist_error\")", got, got.String())
	}
}

func TestReplayGuardRuntimeCompactionBoundsDiskGrowth(t *testing.T) {
	psk := []byte("unit-test-compact-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	baseNow := time.Now().UTC()
	curNow := baseNow
	nowFn := func() time.Time { return curNow }

	// Seed replay.log with an entry 45s old (within 60s retention at startup,
	// so it loads and survives initial compaction).
	expiringTS := baseNow.Add(-45 * time.Second).Unix()
	const expiringNonce = "abcdef0123456789abcdef01"
	if err := securefile.WriteOwnerOnlyFile(replayPath, []byte(fmt.Sprintf("%s %d\n", expiringNonce, expiringTS))); err != nil {
		t.Fatal(err)
	}

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		Now:              nowFn,
		CompactThreshold: 2,
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	// Verify 1st knock at baseNow -> appendedCount=1 (<2), expiring entry still on disk.
	h1 := testClientHelloHandshake(t, "")
	tok1, err := proto.GenerateKnock(psk, h1)
	if err != nil {
		t.Fatal(err)
	}
	copy(h1[6:38], tok1)
	if got := rg.VerifyDetailed(h1); got != knockOK {
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}

	// Advance rg clock by +25s (still within 30s KnockSkew of wall clock, so knock 2 is valid,
	// while cutoff = baseNow - 35s makes the -45s seeded entry expired!).
	curNow = baseNow.Add(25 * time.Second)

	h2 := testClientHelloHandshake(t, "")
	tok2, err := proto.GenerateKnock(psk, h2)
	if err != nil {
		t.Fatal(err)
	}
	copy(h2[6:38], tok2)
	if got := rg.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("knock 2 = %v, want knockOK", got)
	}

	// Compaction must have pruned the expired entry from disk while retaining h1 and h2.
	var data []byte
	waitReplayCondition(t, "runtime compaction to prune expired entry", func() bool {
		var rerr error
		data, rerr = os.ReadFile(replayPath)
		return rerr == nil && !strings.Contains(string(data), expiringNonce)
	})
	if strings.Contains(string(data), expiringNonce) {
		t.Fatalf("expired entry %s was not pruned during runtime compaction:\n%s", expiringNonce, string(data))
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("replay.log line count after compaction = %d, want 2:\n%s", len(lines), string(data))
	}

	// Subsequent knock continues appending to the reopened file and still rejects replay of h2.
	if got := rg.VerifyDetailed(h2); got != knockReplay {
		t.Fatalf("replayed knock 2 = %v, want knockReplay", got)
	}
	h3 := testClientHelloHandshake(t, "")
	tok3, err := proto.GenerateKnock(psk, h3)
	if err != nil {
		t.Fatal(err)
	}
	copy(h3[6:38], tok3)
	if got := rg.VerifyDetailed(h3); got != knockOK {
		t.Fatalf("knock 3 after compaction = %v, want knockOK", got)
	}
}

func TestReplayGuardCompactionFailureResilience(t *testing.T) {
	psk := []byte("unit-test-compact-fail-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	var logBuf syncLogBuffer
	slogger := slog.New(slog.NewTextHandler(&logBuf, nil))

	var compactCalls atomic.Int32
	failFirstCompact := true
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		Slog:             slogger,
		replaceFn: func(tmpPath, path string) error {
			call := compactCalls.Add(1)
			if failFirstCompact && call == 1 {
				return errors.New("simulated rename failure")
			}
			return securefile.ReplaceFileDurable(tmpPath, path)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	makeKnock := func() []byte {
		h := testClientHelloHandshake(t, "")
		tok, err := proto.GenerateKnock(psk, h)
		if err != nil {
			t.Fatal(err)
		}
		copy(h[6:38], tok)
		return h
	}

	// Knock 1: appendedCount=1 (<2).
	h1 := makeKnock()
	if got := rg.VerifyDetailed(h1); got != knockOK {
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}
	// Knock 2: appendedCount reaches 2 -> compaction runs and fails once.
	h2 := makeKnock()
	if got := rg.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("knock 2 = %v, want knockOK", got)
	}
	waitReplayCondition(t, "first compaction attempt and warning log", func() bool {
		return compactCalls.Load() == 1 && strings.Contains(logBuf.String(), "compaction failed")
	})
	if compactCalls.Load() != 1 {
		t.Fatalf("compactCalls after knock 2 = %d, want 1", compactCalls.Load())
	}
	if !strings.Contains(logBuf.String(), "compaction failed") {
		t.Fatalf("expected compaction failure warning in log, got %q", logBuf.String())
	}

	// Knock 3: must NOT retry compaction on every knock (appendedCount was reset to 0).
	h3 := makeKnock()
	if got := rg.VerifyDetailed(h3); got != knockOK {
		t.Fatalf("knock 3 = %v, want knockOK", got)
	}
	if compactCalls.Load() != 1 {
		t.Fatalf("compactCalls after knock 3 = %d, want 1 (must wait for next threshold)", compactCalls.Load())
	}

	// Knock 4: reaches CompactThreshold=2 again -> compaction retries and succeeds.
	h4 := makeKnock()
	if got := rg.VerifyDetailed(h4); got != knockOK {
		t.Fatalf("knock 4 = %v, want knockOK", got)
	}
	waitReplayCondition(t, "second compaction attempt", func() bool {
		return compactCalls.Load() == 2
	})
	if compactCalls.Load() != 2 {
		t.Fatalf("compactCalls after knock 4 = %d, want 2", compactCalls.Load())
	}

	// Reopen via lifecycle seams and verify previously persisted knocks remain
	// replay-rejected while new knocks persist normally.
	rg.Close()
	if got := rg.VerifyDetailed(makeKnock()); got != knockPersistError {
		t.Fatalf("knock after Close() = %v, want knockPersistError", got)
	}
	rg2, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		Slog:             slogger,
	})
	if err != nil {
		t.Fatalf("newReplayGuard(reopen): %v", err)
	}
	defer rg2.Close()
	for idx, h := range [][]byte{h1, h2, h3, h4} {
		if got := rg2.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("reopened replay check for knock %d = %v, want knockReplay", idx+1, got)
		}
	}

	h5 := makeKnock()
	if got := rg2.VerifyDetailed(h5); got != knockOK {
		t.Fatalf("knock 5 after reopen = %v, want knockOK", got)
	}
	if got := rg2.VerifyDetailed(h5); got != knockReplay {
		t.Fatalf("replay of knock 5 = %v, want knockReplay", got)
	}
}

func TestReplayGuardCompactionPersistsAcrossRestartAndLeavesNoTempFiles(t *testing.T) {
	psk := []byte("unit-test-compact-durable-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	makeKnock := func() []byte {
		h := testClientHelloHandshake(t, "")
		tok, err := proto.GenerateKnock(psk, h)
		if err != nil {
			t.Fatal(err)
		}
		copy(h[6:38], tok)
		return h
	}

	h1 := makeKnock()
	h2 := makeKnock()
	if got := rg.VerifyDetailed(h1); got != knockOK {
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}
	if got := rg.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("knock 2 (triggers compaction) = %v, want knockOK", got)
	}
	h3 := makeKnock()
	if got := rg.VerifyDetailed(h3); got != knockOK {
		t.Fatalf("knock 3 (post-compaction append) = %v, want knockOK", got)
	}
	rg.Close()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, ent := range entries {
		if ent.Name() != "replay.log" && ent.Name() != "replay.log.lock" {
			t.Fatalf("unexpected leftover file %q after durable compaction", ent.Name())
		}
	}

	rg2, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
	})
	if err != nil {
		t.Fatalf("newReplayGuard(reopen): %v", err)
	}
	defer rg2.Close()

	for idx, h := range [][]byte{h1, h2, h3} {
		if got := rg2.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("reopened replay check for knock %d = %v, want knockReplay", idx+1, got)
		}
	}
}

func TestReplayGuardReplaceFileDurableAndCompactionFailureHandling(t *testing.T) {
	dir := t.TempDir()
	dstPath := filepath.Join(dir, "durable.dat")
	if err := os.WriteFile(dstPath, []byte("old-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpPath, err := securefile.StageFile(dir, ".tmp-durable-*", []byte("new-data"), 0o600)
	if err != nil {
		t.Fatalf("StageFile: %v", err)
	}
	if err := securefile.ReplaceFileDurable(tmpPath, dstPath); err != nil {
		t.Fatalf("ReplaceFileDurable: %v", err)
	}
	gotBytes, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", dstPath, err)
	}
	if string(gotBytes) != "new-data" {
		t.Fatalf("dst content = %q, want %q", string(gotBytes), "new-data")
	}
	if _, err := os.Stat(tmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file %q still exists after ReplaceFileDurable: err=%v", tmpPath, err)
	}

	// Long-path replacement (>= 260 chars) must also succeed on Windows and Unix.
	longDir := dir
	for len(longDir) < 260 {
		longDir = filepath.Join(longDir, "nested-long-segment-1234567890")
	}
	if err := os.MkdirAll(longDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(longDir): %v", err)
	}
	longDst := filepath.Join(longDir, "durable-long.dat")
	if err := os.WriteFile(longDst, []byte("old-long"), 0o600); err != nil {
		t.Fatalf("WriteFile(longDst): %v", err)
	}
	longTmp, err := securefile.StageFile(longDir, ".tmp-long-*", []byte("new-long"), 0o600)
	if err != nil {
		t.Fatalf("StageFile(longDir): %v", err)
	}
	if err := securefile.ReplaceFileDurable(longTmp, longDst); err != nil {
		t.Fatalf("ReplaceFileDurable(long path len=%d): %v", len(longDst), err)
	}
	gotLong, err := os.ReadFile(longDst)
	if err != nil {
		t.Fatalf("ReadFile(longDst): %v", err)
	}
	if string(gotLong) != "new-long" {
		t.Fatalf("longDst content = %q, want %q", string(gotLong), "new-long")
	}

	// On Unix, a 0500 replay directory prevents creating a compaction temp file
	// without closing the already-open rg.file, so subsequent valid knocks keep
	// persisting and replay-rejecting. Separately, via external seams, VerifyDetailed
	// fails closed with knockPersistError after Close(), and newReplayGuard fails
	// closed when opening a read-only (0400) ledger until permissions are restored.
	if runtime.GOOS != "windows" {
		psk := []byte("unit-test-compact-fail-unix-psk")
		roDir := filepath.Join(t.TempDir(), "replay-dir")
		if err := os.MkdirAll(roDir, 0o700); err != nil {
			t.Fatal(err)
		}
		replayPath := filepath.Join(roDir, "replay.log")
		var logBuf syncLogBuffer
		slogger := slog.New(slog.NewTextHandler(&logBuf, nil))
		rg, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile:       replayPath,
			CompactThreshold: 2,
			Slog:             slogger,
		})
		if err != nil {
			t.Fatalf("newReplayGuard: %v", err)
		}
		defer rg.Close()

		makeKnock := func() []byte {
			h := testClientHelloHandshake(t, "")
			tok, err := proto.GenerateKnock(psk, h)
			if err != nil {
				t.Fatal(err)
			}
			copy(h[6:38], tok)
			return h
		}
		h1 := makeKnock()
		if got := rg.VerifyDetailed(h1); got != knockOK {
			t.Fatalf("knock 1 = %v, want knockOK", got)
		}
		if err := os.Chmod(replayPath, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(replayPath, 0o600) })
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		// Knock 2 writes to already-open fd, then triggers compaction which fails on read-only dir.
		h2 := makeKnock()
		if got := rg.VerifyDetailed(h2); got != knockOK {
			t.Fatalf("knock 2 = %v, want knockOK", got)
		}
		waitReplayCondition(t, "compaction failed warning", func() bool {
			return strings.Contains(logBuf.String(), "compaction failed")
		})
		// Because writeTempFile failed before closing rg.file, Knock 3 must still persist and replay-reject
		// even though replayPath itself is 0400 (reopening would have failed!).
		h3 := makeKnock()
		if got := rg.VerifyDetailed(h3); got != knockOK {
			t.Fatalf("knock 3 while dir read-only = %v, want knockOK", got)
		}
		if got := rg.VerifyDetailed(h3); got != knockReplay {
			t.Fatalf("replay of knock 3 while dir read-only = %v, want knockReplay", got)
		}
		if err := os.Chmod(roDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(replayPath, 0o600); err != nil {
			t.Fatal(err)
		}

		// Close and reopen to prove Knock 3 was persisted on disk despite failed compaction.
		rg.Close()
		rgReopened, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile:       replayPath,
			CompactThreshold: 2,
			Slog:             slogger,
		})
		if err != nil {
			t.Fatalf("newReplayGuard(reopen): %v", err)
		}
		defer rgReopened.Close()
		for idx, h := range [][]byte{h1, h2, h3} {
			if got := rgReopened.VerifyDetailed(h); got != knockReplay {
				t.Fatalf("reopened replay check for knock %d = %v, want knockReplay", idx+1, got)
			}
		}

		// Separately, via external seams only:
		// 1. After Close(), VerifyDetailed fails closed with knockPersistError.
		// 2. When replayPath is read-only (0400) on startup, newReplayGuard fails closed.
		// 3. Restoring 0600 allows newReplayGuard to reopen, reject h1..h3, and persist/replay h4.
		rgReopened.Close()
		h4 := makeKnock()
		if got := rgReopened.VerifyDetailed(h4); got != knockPersistError {
			t.Fatalf("knock 4 after Close() = %v, want knockPersistError", got)
		}
		if err := os.Chmod(replayPath, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(replayPath, 0o600) })
		if _, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile:       replayPath,
			CompactThreshold: 2,
			Slog:             slogger,
		}); err == nil {
			t.Fatal("expected newReplayGuard on 0400 replay file to fail closed")
		}
		if err := os.Chmod(replayPath, 0o600); err != nil {
			t.Fatal(err)
		}
		rgRestored, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile:       replayPath,
			CompactThreshold: 2,
			Slog:             slogger,
		})
		if err != nil {
			t.Fatalf("newReplayGuard after chmod 0600: %v", err)
		}
		defer rgRestored.Close()
		for idx, h := range [][]byte{h1, h2, h3} {
			if got := rgRestored.VerifyDetailed(h); got != knockReplay {
				t.Fatalf("restored replay check for knock %d = %v, want knockReplay", idx+1, got)
			}
		}
		if got := rgRestored.VerifyDetailed(h4); got != knockOK {
			t.Fatalf("knock 4 after ledger permissions restored = %v, want knockOK", got)
		}
		if got := rgRestored.VerifyDetailed(h4); got != knockReplay {
			t.Fatalf("replay of knock 4 = %v, want knockReplay", got)
		}
	}
}

func TestReplayGuardRejectsSymlinkDotDotParentDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/.. parent test applies to non-Windows kernels")
	}
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	nested := filepath.Join(realDir, "nested")
	linkDir := filepath.Join(base, "linkdir")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(linkDir, "sym")
	if err := os.Symlink(nested, sym); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}

	rawReplayPath := sym + string(filepath.Separator) + ".." + string(filepath.Separator) + "replay.log"
	psk := []byte("symlink-dotdot-replay-psk")
	if _, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       rawReplayPath,
		CompactThreshold: 1,
	}); err == nil {
		t.Fatalf("newReplayGuard(%q) succeeded across symlinked ancestor, want rejection", rawReplayPath)
	}
	if _, err := os.Stat(filepath.Join(realDir, "replay.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected replay ledger in realDir: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(linkDir, "replay.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected replay ledger in linkDir: err=%v", err)
	}
}

func makeValidKnock(t *testing.T, psk []byte) []byte {
	t.Helper()
	h := testClientHelloHandshake(t, "")
	tok, err := proto.GenerateKnock(psk, h)
	if err != nil {
		t.Fatalf("GenerateKnock: %v", err)
	}
	copy(h[6:38], tok)
	return h
}

func TestReplayGuardConcurrentBurstBatchesSyncCalls(t *testing.T) {
	psk := []byte("burst-batch-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	var syncCalls atomic.Int32
	firstSyncStarted := make(chan struct{})
	releaseFirstSync := make(chan struct{})
	var firstOnce sync.Once

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		syncFn: func(f *os.File) error {
			syncCalls.Add(1)
			firstOnce.Do(func() {
				close(firstSyncStarted)
				<-releaseFirstSync
			})
			return f.Sync()
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	const totalKnocks = 24
	knocks := make([][]byte, totalKnocks)
	for i := range knocks {
		knocks[i] = makeValidKnock(t, psk)
	}

	results := make([]knockOutcome, totalKnocks)
	var wg sync.WaitGroup

	// Knock 0 enters Sync() and pauses so knocks 1..N-1 arrive concurrently.
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = rg.VerifyDetailed(knocks[0])
	}()

	select {
	case <-firstSyncStarted:
	case <-time.After(5 * time.Second):
		close(releaseFirstSync)
		t.Fatal("timed out waiting for first Sync()")
	}

	var launched sync.WaitGroup
	for i := 1; i < totalKnocks; i++ {
		launched.Add(1)
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			launched.Done()
			results[idx] = rg.VerifyDetailed(knocks[idx])
		}(i)
	}
	launched.Wait()
	// Give concurrent callers time to enter rg.batch while Sync() is blocked.
	time.Sleep(50 * time.Millisecond)
	close(releaseFirstSync)
	wg.Wait()

	for i, got := range results {
		if got != knockOK {
			t.Fatalf("knock %d = %v, want knockOK", i, got)
		}
	}
	if got := syncCalls.Load(); got >= totalKnocks || got < 1 {
		t.Fatalf("Sync() call count = %d for %d concurrent knocks, want 1 <= calls < %d", got, totalKnocks, totalKnocks)
	}

	// Verify every accepted knock survived simulated process restart.
	rg.Close()
	rgRestart, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
	})
	if err != nil {
		t.Fatalf("newReplayGuard(restart): %v", err)
	}
	defer rgRestart.Close()
	for i, h := range knocks {
		if got := rgRestart.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("restarted replay check for knock %d = %v, want knockReplay", i, got)
		}
	}
}

func TestReplayGuardConcurrentDuplicateNonceYieldsOneOKAndRestReplay(t *testing.T) {
	psk := []byte("dup-nonce-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		syncFn: func(f *os.File) error {
			// Hold first sync briefly so all duplicate callers contend while key is inFlight.
			time.Sleep(30 * time.Millisecond)
			return f.Sync()
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	hello := makeValidKnock(t, psk)
	const callers = 16
	outcomes := make([]knockOutcome, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			outcomes[idx] = rg.VerifyDetailed(hello)
		}(i)
	}
	close(start)
	wg.Wait()

	var okCount, replayCount int
	for i, got := range outcomes {
		switch got {
		case knockOK:
			okCount++
		case knockReplay:
			replayCount++
		default:
			t.Fatalf("caller %d outcome = %v, want knockOK or knockReplay", i, got)
		}
	}
	if okCount != 1 || replayCount != callers-1 {
		t.Fatalf("duplicate outcomes: ok=%d replay=%d, want ok=1 replay=%d", okCount, replayCount, callers-1)
	}

	rg.Close()
	rgRestart, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(restart): %v", err)
	}
	defer rgRestart.Close()
	if got := rgRestart.VerifyDetailed(hello); got != knockReplay {
		t.Fatalf("restarted replay check = %v, want knockReplay", got)
	}
}

func TestReplayGuardSlowCompactionPersistsConcurrentKnocksAcrossRestart(t *testing.T) {
	psk := []byte("slow-compact-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	compactionStarted := make(chan struct{})
	releaseCompaction := make(chan struct{})
	var compactOnce sync.Once

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		replaceFn: func(tmpPath, dstPath string) error {
			compactOnce.Do(func() {
				close(compactionStarted)
				<-releaseCompaction
			})
			return securefile.ReplaceFileDurable(tmpPath, dstPath)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	const totalKnocks = 14
	knocks := make([][]byte, totalKnocks)
	for i := range knocks {
		knocks[i] = makeValidKnock(t, psk)
	}

	// Knock 0 increments appendedCount to 1.
	if got := rg.VerifyDetailed(knocks[0]); got != knockOK {
		t.Fatalf("knock 0 = %v, want knockOK", got)
	}

	// Knock 1 triggers compaction and pauses inside ReplaceFileDurable.
	results := make([]knockOutcome, totalKnocks)
	results[0] = knockOK
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[1] = rg.VerifyDetailed(knocks[1])
	}()

	select {
	case <-compactionStarted:
	case <-time.After(5 * time.Second):
		close(releaseCompaction)
		t.Fatal("timed out waiting for compaction to start")
	}

	// Concurrent knocks 2..totalKnocks-1 arrive while compaction is blocked.
	var launched sync.WaitGroup
	for i := 2; i < totalKnocks; i++ {
		launched.Add(1)
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			launched.Done()
			results[idx] = rg.VerifyDetailed(knocks[idx])
		}(i)
	}
	launched.Wait()
	time.Sleep(50 * time.Millisecond)
	close(releaseCompaction)
	wg.Wait()

	for i, got := range results {
		if got != knockOK {
			t.Fatalf("knock %d = %v, want knockOK", i, got)
		}
	}

	rg.Close()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, ent := range entries {
		if ent.Name() != "replay.log" && ent.Name() != "replay.log.lock" {
			t.Fatalf("unexpected leftover file %q after compaction", ent.Name())
		}
	}

	rgRestart, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
	})
	if err != nil {
		t.Fatalf("newReplayGuard(restart): %v", err)
	}
	defer rgRestart.Close()
	for i, h := range knocks {
		if got := rgRestart.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("restarted replay check for knock %d = %v, want knockReplay", i, got)
		}
	}
}

func TestReplayGuardFailedCompactionLeaksNoTempFilesAndSyncFailureClearsInFlight(t *testing.T) {
	psk := []byte("failed-compact-cleanup-psk")
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")

	var logBuf syncLogBuffer
	slogger := slog.New(slog.NewTextHandler(&logBuf, nil))

	var replaceCalls atomic.Int32
	var failNextSync atomic.Bool
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		Slog:             slogger,
		syncFn: func(f *os.File) error {
			if failNextSync.Swap(false) {
				return errors.New("simulated sync error")
			}
			return f.Sync()
		},
		replaceFn: func(tmpPath, dstPath string) error {
			if replaceCalls.Add(1) == 1 {
				return errors.New("simulated replace failure")
			}
			return securefile.ReplaceFileDurable(tmpPath, dstPath)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	// Sync error fails closed and removes nonce from inFlight so retry succeeds.
	hRetry := makeValidKnock(t, psk)
	failNextSync.Store(true)
	if got := rg.VerifyDetailed(hRetry); got != knockPersistError {
		t.Fatalf("knock on sync failure = %v, want knockPersistError", got)
	}
	if got := rg.VerifyDetailed(hRetry); got != knockOK {
		t.Fatalf("retry of previously failed knock = %v, want knockOK", got)
	}

	// Second knock hits CompactThreshold=2; staged replace fails and must clean up temp file.
	h2 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("knock 2 = %v, want knockOK", got)
	}
	waitReplayCondition(t, "failed compaction warning and temp cleanup", func() bool {
		return replaceCalls.Load() == 1 && strings.Contains(logBuf.String(), "compaction failed")
	})
	if replaceCalls.Load() != 1 {
		t.Fatalf("replaceCalls = %d, want 1", replaceCalls.Load())
	}
	if !strings.Contains(logBuf.String(), "compaction failed") {
		t.Fatalf("expected compaction failed warning in log, got %q", logBuf.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, ent := range entries {
		if ent.Name() != "replay.log" && ent.Name() != "replay.log.lock" {
			t.Fatalf("leaked temp file %q after failed compaction", ent.Name())
		}
	}

	// Subsequent knocks succeed, trigger healthy compaction, and persist across restart.
	h3 := makeValidKnock(t, psk)
	h4 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h3); got != knockOK {
		t.Fatalf("knock 3 = %v, want knockOK", got)
	}
	if got := rg.VerifyDetailed(h4); got != knockOK {
		t.Fatalf("knock 4 = %v, want knockOK", got)
	}
	waitReplayCondition(t, "healthy compaction replace", func() bool {
		return replaceCalls.Load() == 2
	})
	if replaceCalls.Load() != 2 {
		t.Fatalf("replaceCalls after knock 4 = %d, want 2", replaceCalls.Load())
	}

	rg.Close()
	rgRestart, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(restart): %v", err)
	}
	defer rgRestart.Close()
	for i, h := range [][]byte{hRetry, h2, h3, h4} {
		if got := rgRestart.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("restarted replay check %d = %v, want knockReplay", i, got)
		}
	}
}

func TestReplayGuardCloseJoinsPersistAndCleanupLoops(t *testing.T) {
	hasGoroutine := func(substr string) bool {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		return strings.Contains(string(buf[:n]), substr)
	}

	psk := []byte("close-join-persist-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")
	rg, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for !hasGoroutine("replayGuard).persistLoop") || !hasGoroutine("replayGuard).cleanupLoop") {
		if time.Now().After(deadline) {
			rg.Close()
			t.Fatal("replayGuard background goroutines never started")
		}
		runtime.Gosched()
	}

	if got := rg.VerifyDetailed(makeValidKnock(t, psk)); got != knockOK {
		rg.Close()
		t.Fatalf("VerifyDetailed = %v, want knockOK", got)
	}

	rg.Close()
	rg.Close() // Idempotent Close().

	if hasGoroutine("replayGuard).persistLoop") {
		t.Fatal("replayGuard.Close() returned while persistLoop goroutine was still running")
	}
	if hasGoroutine("replayGuard).cleanupLoop") {
		t.Fatal("replayGuard.Close() returned while cleanupLoop goroutine was still running")
	}
}

func TestReplayGuardCloseFailsQueuedBatchRequests(t *testing.T) {
	psk := []byte("close-fails-queued-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	firstSyncStarted := make(chan struct{})
	releaseFirstSync := make(chan struct{})
	var firstOnce sync.Once

	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		syncFn: func(f *os.File) error {
			firstOnce.Do(func() {
				close(firstSyncStarted)
				<-releaseFirstSync
			})
			return f.Sync()
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	firstDone := make(chan knockOutcome, 1)
	go func() {
		firstDone <- rg.VerifyDetailed(makeValidKnock(t, psk))
	}()

	select {
	case <-firstSyncStarted:
	case <-time.After(5 * time.Second):
		close(releaseFirstSync)
		rg.Close()
		t.Fatal("timed out waiting for first Sync()")
	}

	const queuedCount = 4
	queuedDone := make(chan knockOutcome, queuedCount)
	var launched sync.WaitGroup
	for i := 0; i < queuedCount; i++ {
		launched.Add(1)
		h := makeValidKnock(t, psk)
		go func(hello []byte) {
			launched.Done()
			queuedDone <- rg.VerifyDetailed(hello)
		}(h)
	}
	launched.Wait()
	time.Sleep(50 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		rg.Close()
		close(closeDone)
	}()

	for i := 0; i < queuedCount; i++ {
		select {
		case got := <-queuedDone:
			if got != knockPersistError {
				close(releaseFirstSync)
				<-closeDone
				t.Fatalf("queued knock %d after Close() = %v, want knockPersistError", i, got)
			}
		case <-time.After(5 * time.Second):
			close(releaseFirstSync)
			<-closeDone
			t.Fatalf("timed out waiting for queued knock %d to fail on Close()", i)
		}
	}

	close(releaseFirstSync)
	if got := <-firstDone; got != knockOK {
		<-closeDone
		t.Fatalf("in-flight first knock = %v, want knockOK", got)
	}
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Close() to finish")
	}
}

func TestReplayGuardPartialWriteTruncatesAndRecovers(t *testing.T) {
	psk := []byte("partial-write-recover-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	var writeCalls int
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		writeFn: func(f *os.File, b []byte) (int, error) {
			writeCalls++
			if writeCalls == 2 {
				half := len(b) / 2
				if half == 0 {
					half = 1
				}
				n, _ := f.Write(b[:half])
				return n, errors.New("simulated disk full mid-line")
			}
			return f.Write(b)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	h1 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h1); got != knockOK {
		rg.Close()
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}

	// Second knock suffers partial write + error; partial bytes must be truncated back.
	h2 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h2); got != knockPersistError {
		rg.Close()
		t.Fatalf("knock 2 partial write = %v, want knockPersistError", got)
	}

	// Third knock succeeds cleanly on its own line without concatenating onto h2's partial write.
	h3 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h3); got != knockOK {
		rg.Close()
		t.Fatalf("knock 3 after partial write = %v, want knockOK", got)
	}
	rg.Close()

	// Verify file contents have exactly 2 clean newline-terminated lines (h1 and h3) and restart loads cleanly.
	raw, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("replay.log lines = %d (%q), want 2", len(lines), string(raw))
	}

	rgReopened, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(reopen): %v", err)
	}
	defer rgReopened.Close()
	if got := rgReopened.VerifyDetailed(h1); got != knockReplay {
		t.Fatalf("reopened h1 = %v, want knockReplay", got)
	}
	if got := rgReopened.VerifyDetailed(h3); got != knockReplay {
		t.Fatalf("reopened h3 = %v, want knockReplay", got)
	}
	if got := rgReopened.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("reopened h2 (never committed) = %v, want knockOK", got)
	}
}

func TestReplayGuardTriggeringBatchReturnsBeforeSlowCompaction(t *testing.T) {
	psk := []byte("non-blocking-compaction-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	compactionStarted := make(chan struct{})
	releaseCompaction := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseCompaction) })
	})

	var compactOnce sync.Once
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		replaceFn: func(tmpPath, dstPath string) error {
			compactOnce.Do(func() {
				close(compactionStarted)
				<-releaseCompaction
			})
			return securefile.ReplaceFileDurable(tmpPath, dstPath)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	h1 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h1); got != knockOK {
		rg.Close()
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}

	h2 := makeValidKnock(t, psk)
	outcomeCh := make(chan knockOutcome, 1)
	go func() {
		outcomeCh <- rg.VerifyDetailed(h2)
	}()

	select {
	case <-compactionStarted:
	case <-time.After(5 * time.Second):
		releaseOnce.Do(func() { close(releaseCompaction) })
		rg.Close()
		t.Fatal("timed out waiting for compaction to start")
	}

	// Triggering batch must already have received knockOK even while replaceFn is blocked.
	select {
	case got := <-outcomeCh:
		if got != knockOK {
			releaseOnce.Do(func() { close(releaseCompaction) })
			rg.Close()
			t.Fatalf("knock 2 = %v, want knockOK", got)
		}
	case <-time.After(1 * time.Second):
		releaseOnce.Do(func() { close(releaseCompaction) })
		rg.Close()
		t.Fatal("triggering knock stalled behind blocked compaction")
	}

	// Releasing compaction and calling Close() joins persistLoop cleanly.
	releaseOnce.Do(func() { close(releaseCompaction) })
	rg.Close()

	rgRestart, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(restart): %v", err)
	}
	defer rgRestart.Close()
	if got := rgRestart.VerifyDetailed(h1); got != knockReplay {
		t.Fatalf("reopened h1 = %v, want knockReplay", got)
	}
	if got := rgRestart.VerifyDetailed(h2); got != knockReplay {
		t.Fatalf("reopened h2 = %v, want knockReplay", got)
	}
}

func TestReplayGuardUnrecoverablePartialWriteCompactsAndSurvivesRestart(t *testing.T) {
	psk := []byte("torn-line-compact-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	var writeCalls int
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		writeFn: func(f *os.File, b []byte) (int, error) {
			writeCalls++
			if writeCalls == 2 {
				half := len(b) / 2
				if half == 0 {
					half = 1
				}
				n, _ := f.Write(b[:half])
				// Force fd Truncate to fail as well, exercising unrecoverable partial-write fallback.
				_ = f.Close()
				return n, errors.New("simulated partial write with closed handle")
			}
			return f.Write(b)
		},
		truncatePathFn: func(*os.File, string, int64) error {
			return errors.New("simulated path truncate failure")
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	h1 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h1); got != knockOK {
		rg.Close()
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}

	// Knock 2 writes a torn line without trailing newline and both Truncate attempts fail;
	// recovery compaction must rewrite the file cleanly so subsequent appends and restart succeed.
	h2 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h2); got != knockPersistError {
		rg.Close()
		t.Fatalf("knock 2 = %v, want knockPersistError", got)
	}

	h3 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h3); got != knockOK {
		rg.Close()
		t.Fatalf("knock 3 = %v, want knockOK", got)
	}
	rg.Close()

	raw, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("replay.log lines = %d (%q), want 2 clean lines", len(lines), string(raw))
	}

	rgReopened, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(reopen): %v", err)
	}
	defer rgReopened.Close()
	if got := rgReopened.VerifyDetailed(h1); got != knockReplay {
		t.Fatalf("reopened h1 = %v, want knockReplay", got)
	}
	if got := rgReopened.VerifyDetailed(h3); got != knockReplay {
		t.Fatalf("reopened h3 = %v, want knockReplay", got)
	}
	if got := rgReopened.VerifyDetailed(h2); got != knockOK {
		t.Fatalf("reopened h2 (never committed) = %v, want knockOK", got)
	}
}

func TestReplayGuardSyncFailureTruncatesAndRecovers(t *testing.T) {
	t.Run("truncate_rollback", func(t *testing.T) {
		psk := []byte("sync-fail-truncate-psk")
		replayPath := filepath.Join(t.TempDir(), "replay.log")

		var syncCalls atomic.Int32
		var replaceCalls atomic.Int32
		rg, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile:       replayPath,
			CompactThreshold: 2,
			syncFn: func(f *os.File) error {
				if syncCalls.Add(1) == 2 {
					return errors.New("simulated sync failure")
				}
				return f.Sync()
			},
			replaceFn: func(tmpPath, dstPath string) error {
				replaceCalls.Add(1)
				return securefile.ReplaceFileDurable(tmpPath, dstPath)
			},
		})
		if err != nil {
			t.Fatalf("newReplayGuard: %v", err)
		}

		h1 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h1); got != knockOK {
			rg.Close()
			t.Fatalf("knock 1 = %v, want knockOK", got)
		}
		rawBeforeH2, err := os.ReadFile(replayPath)
		if err != nil {
			rg.Close()
			t.Fatal(err)
		}

		// Knock 2 writes to the file, then fails syncFn; preOffset truncation must remove it.
		h2 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h2); got != knockPersistError {
			rg.Close()
			t.Fatalf("knock 2 on sync failure = %v, want knockPersistError", got)
		}
		rawAfterH2, err := os.ReadFile(replayPath)
		if err != nil {
			rg.Close()
			t.Fatal(err)
		}
		if !bytes.Equal(rawAfterH2, rawBeforeH2) {
			rg.Close()
			t.Fatalf("replay.log after sync failure = %q, want rollback to %q", string(rawAfterH2), string(rawBeforeH2))
		}

		// Knock 3 succeeds and reaches CompactThreshold=2, triggering healthy compaction.
		h3 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h3); got != knockOK {
			rg.Close()
			t.Fatalf("knock 3 = %v, want knockOK", got)
		}
		rg.Close()

		if replaceCalls.Load() != 1 {
			t.Fatalf("replaceCalls = %d, want 1", replaceCalls.Load())
		}
		raw, err := os.ReadFile(replayPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("replay.log lines = %d (%q), want 2", len(lines), string(raw))
		}

		rgReopened, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
		if err != nil {
			t.Fatalf("newReplayGuard(reopen): %v", err)
		}
		defer rgReopened.Close()
		if got := rgReopened.VerifyDetailed(h1); got != knockReplay {
			t.Fatalf("reopened h1 = %v, want knockReplay", got)
		}
		if got := rgReopened.VerifyDetailed(h3); got != knockReplay {
			t.Fatalf("reopened h3 = %v, want knockReplay", got)
		}
		if got := rgReopened.VerifyDetailed(h2); got != knockOK {
			t.Fatalf("reopened h2 (never committed) = %v, want knockOK", got)
		}
	})

	t.Run("compaction_fallback", func(t *testing.T) {
		psk := []byte("sync-fail-compact-psk")
		replayPath := filepath.Join(t.TempDir(), "replay.log")

		var syncCalls atomic.Int32
		var replaceCalls atomic.Int32
		rg, err := newReplayGuard(psk, replayGuardOptions{
			ReplayFile: replayPath,
			syncFn: func(f *os.File) error {
				if syncCalls.Add(1) == 2 {
					_ = f.Close()
					return errors.New("simulated sync failure with closed handle")
				}
				return f.Sync()
			},
			truncatePathFn: func(*os.File, string, int64) error {
				return errors.New("simulated path truncate failure")
			},
			replaceFn: func(tmpPath, dstPath string) error {
				replaceCalls.Add(1)
				return securefile.ReplaceFileDurable(tmpPath, dstPath)
			},
		})
		if err != nil {
			t.Fatalf("newReplayGuard: %v", err)
		}

		h1 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h1); got != knockOK {
			rg.Close()
			t.Fatalf("knock 1 = %v, want knockOK", got)
		}

		h2 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h2); got != knockPersistError {
			rg.Close()
			t.Fatalf("knock 2 = %v, want knockPersistError", got)
		}
		if replaceCalls.Load() != 1 {
			rg.Close()
			t.Fatalf("replaceCalls after sync fallback = %d, want 1", replaceCalls.Load())
		}

		h3 := makeValidKnock(t, psk)
		if got := rg.VerifyDetailed(h3); got != knockOK {
			rg.Close()
			t.Fatalf("knock 3 = %v, want knockOK", got)
		}
		rg.Close()

		rgReopened, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
		if err != nil {
			t.Fatalf("newReplayGuard(reopen): %v", err)
		}
		defer rgReopened.Close()
		if got := rgReopened.VerifyDetailed(h1); got != knockReplay {
			t.Fatalf("reopened h1 = %v, want knockReplay", got)
		}
		if got := rgReopened.VerifyDetailed(h3); got != knockReplay {
			t.Fatalf("reopened h3 = %v, want knockReplay", got)
		}
		if got := rgReopened.VerifyDetailed(h2); got != knockOK {
			t.Fatalf("reopened h2 (never committed) = %v, want knockOK", got)
		}
	})
}

func TestReplayGuardNeedsRecoveryCompactsBeforeNextAppend(t *testing.T) {
	psk := []byte("needs-recovery-compact-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	var writeCalls atomic.Int32
	var replaceCalls atomic.Int32
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile: replayPath,
		writeFn: func(f *os.File, b []byte) (int, error) {
			if writeCalls.Add(1) == 2 {
				half := len(b) / 2
				if half == 0 {
					half = 1
				}
				n, _ := f.Write(b[:half])
				_ = f.Close()
				return n, errors.New("simulated partial write with closed handle")
			}
			return f.Write(b)
		},
		truncatePathFn: func(*os.File, string, int64) error {
			return errors.New("simulated path truncate failure")
		},
		replaceFn: func(tmpPath, dstPath string) error {
			if replaceCalls.Add(1) <= 2 {
				return errors.New("simulated recovery replace failure")
			}
			return securefile.ReplaceFileDurable(tmpPath, dstPath)
		},
	})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}

	h1 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h1); got != knockOK {
		rg.Close()
		t.Fatalf("knock 1 = %v, want knockOK", got)
	}

	// Knock 2 writes a torn line, fails both Truncate paths, and fails recovery compaction once.
	h2 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h2); got != knockPersistError {
		rg.Close()
		t.Fatalf("knock 2 = %v, want knockPersistError", got)
	}
	if replaceCalls.Load() != 1 {
		rg.Close()
		t.Fatalf("replaceCalls after knock 2 = %d, want 1", replaceCalls.Load())
	}
	rawTorn, err := os.ReadFile(replayPath)
	if err != nil {
		rg.Close()
		t.Fatal(err)
	}
	if strings.HasSuffix(string(rawTorn), "\n") {
		rg.Close()
		t.Fatalf("expected unterminated torn line on disk after failed recovery, got %q", string(rawTorn))
	}

	// Knock 3 hits ensureAppendFile with needsRecovery=true; recovery compaction fails again
	// and must abort BEFORE opening O_APPEND or calling writeFn.
	h3 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h3); got != knockPersistError {
		rg.Close()
		t.Fatalf("knock 3 = %v, want knockPersistError", got)
	}
	if replaceCalls.Load() != 2 {
		rg.Close()
		t.Fatalf("replaceCalls after knock 3 = %d, want 2", replaceCalls.Load())
	}
	if writeCalls.Load() != 2 {
		rg.Close()
		t.Fatalf("writeCalls after failed recovery = %d, want 2 (no append before recovery)", writeCalls.Load())
	}

	// Knock 4 triggers recovery compaction in ensureAppendFile, succeeds, and appends cleanly.
	h4 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h4); got != knockOK {
		rg.Close()
		t.Fatalf("knock 4 = %v, want knockOK", got)
	}
	if replaceCalls.Load() != 3 {
		rg.Close()
		t.Fatalf("replaceCalls after knock 4 = %d, want 3", replaceCalls.Load())
	}

	// Knock 5 appends a subsequent line so h4 is not the trailing line on restart.
	h5 := makeValidKnock(t, psk)
	if got := rg.VerifyDetailed(h5); got != knockOK {
		rg.Close()
		t.Fatalf("knock 5 = %v, want knockOK", got)
	}
	if replaceCalls.Load() != 3 {
		rg.Close()
		t.Fatalf("replaceCalls after knock 5 = %d, want 3 (needsRecovery cleared)", replaceCalls.Load())
	}
	rg.Close()

	raw, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("replay.log lines = %d (%q), want 3 clean lines", len(lines), string(raw))
	}

	rgReopened, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(reopen): %v", err)
	}
	defer rgReopened.Close()
	for i, h := range [][]byte{h1, h4, h5} {
		if got := rgReopened.VerifyDetailed(h); got != knockReplay {
			t.Fatalf("reopened committed knock %d = %v, want knockReplay", i, got)
		}
	}
	for i, h := range [][]byte{h2, h3} {
		if got := rgReopened.VerifyDetailed(h); got != knockOK {
			t.Fatalf("reopened uncommitted knock %d = %v, want knockOK", i, got)
		}
	}
}

func TestReplayGuardSecondInstanceFailsClosedWhileFirstActive(t *testing.T) {
	psk := []byte("replay-lock-contention-psk")
	replayPath := filepath.Join(t.TempDir(), "replay.log")

	rg1, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(first): %v", err)
	}
	if _, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath}); !errors.Is(err, securefile.ErrLockContention) {
		rg1.Close()
		t.Fatalf("newReplayGuard(second while first open) = %v, want ErrLockContention", err)
	}
	rg1.Close()

	rg2, err := newReplayGuard(psk, replayGuardOptions{ReplayFile: replayPath})
	if err != nil {
		t.Fatalf("newReplayGuard(after Close): %v", err)
	}
	rg2.Close()
}

func TestLoadReplayLinesRejectsMalformedNewlineTerminatedLastLine(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000000, 0)
	rg := &replayGuard{seen: make(map[[12]byte]int64)}
	validLine := fmt.Sprintf("%024x %d\n", 1, now.Unix())

	if err := rg.loadReplayLines([]byte(validLine+"bad\n"), now.Unix()-60); err == nil {
		t.Fatal("loadReplayLines(bad\\n) = nil, want error for newline-terminated malformed line")
	}
	if err := rg.loadReplayLines([]byte(validLine+"bad\n\r"), now.Unix()-60); err == nil {
		t.Fatal("loadReplayLines(bad\\n\\r) = nil, want error for newline-terminated malformed line before \\r")
	}
	rg2 := &replayGuard{seen: make(map[[12]byte]int64)}
	if err := rg2.loadReplayLines([]byte(validLine+"01020304"), now.Unix()-60); err != nil {
		t.Fatalf("loadReplayLines(unterminated torn tail) = %v, want nil", err)
	}
	if len(rg2.seen) != 1 {
		t.Fatalf("seen count = %d, want 1", len(rg2.seen))
	}
	// Blank newline-terminated records must be rejected rather than silently accepted.
	for _, blankCase := range []string{"\n", "\r\n", validLine + "\n", validLine + "\r\n\n"} {
		rgBlank := &replayGuard{seen: make(map[[12]byte]int64)}
		if err := rgBlank.loadReplayLines([]byte(blankCase), now.Unix()-60); err == nil {
			t.Fatalf("loadReplayLines(%q) = nil, want error for blank terminated line", blankCase)
		}
	}
}

func TestReplayGuardPreservesReplacementOnIdentityMismatch(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	replayPath := filepath.Join(dir, "replay.log")
	if err := securefile.WriteOwnerOnlyFile(replayPath, []byte("original replay file")); err != nil {
		t.Fatal(err)
	}

	// Recreate the identities seen by recovery after the log path is replaced.
	originalPath := filepath.Join(dir, "original.log")
	if err := os.Rename(replayPath, originalPath); err != nil {
		t.Fatal(err)
	}
	openOriginal, err := os.Open(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	defer openOriginal.Close()
	sentinel := []byte("unrelated read-only replacement\n")
	if err := os.WriteFile(replayPath, sentinel, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(replayPath, 0o600) })
	rg := &replayGuard{
		file:           openOriginal,
		filePath:       replayPath,
		truncatePathFn: securefile.TruncateOpenFileNoFollow,
		replaceFn:      securefile.ReplaceFileDurable,
	}
	rg.recoverFailedBatchWrite(true, 0, "write")
	if !errors.Is(rg.persistFatalErr, securefile.ErrFileIdentityChanged) {
		t.Fatalf("persistence error = %v, want ErrFileIdentityChanged", rg.persistFatalErr)
	}
	if err := rg.ensureAppendFile(); !errors.Is(err, securefile.ErrFileIdentityChanged) {
		t.Fatalf("reopening append file = %v, want ErrFileIdentityChanged", err)
	}
	gotBytes, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, sentinel) {
		t.Fatalf("replacement file at %q was modified/overwritten: got=%q want=%q", replayPath, gotBytes, sentinel)
	}
}

func TestReplayGuardCompactionPreservesReplacedLedger(t *testing.T) {
	t.Parallel()
	const sentinel = "replacement ledger"
	for _, threshold := range []bool{true, false} {
		name := "missing_offset_recovery"
		if threshold {
			name = "threshold"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, original := filepath.Join(dir, "replay.log"), filepath.Join(dir, "original.log")
			psk := []byte("compaction-identity-test")
			var replacements atomic.Int32
			replaceFn := func(staged, target string) error {
				replacements.Add(1)
				return securefile.ReplaceFileDurable(staged, target)
			}
			var rg *replayGuard
			if threshold {
				var err error
				rg, err = newReplayGuard(psk, replayGuardOptions{ReplayFile: path, CompactThreshold: 1, replaceFn: replaceFn})
				if err != nil {
					t.Fatal(err)
				}
				defer rg.Close()
			} else if err := securefile.WriteOwnerOnlyFile(path, []byte("original ledger")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, original); err != nil {
				t.Fatal(err)
			}
			if err := securefile.WriteOwnerOnlyFile(path, []byte(sentinel)); err != nil {
				t.Fatal(err)
			}
			if threshold {
				// The first knock reaches threshold compaction. The next batch
				// synchronizes with completion and must fail closed.
				_ = rg.VerifyDetailed(makeValidKnock(t, psk))
				if got := rg.VerifyDetailed(makeValidKnock(t, psk)); got != knockPersistError {
					t.Fatalf("knock after replacement = %v, want persistence error", got)
				}
			} else {
				f, err := os.Open(original)
				if err != nil {
					t.Fatal(err)
				}
				info, statErr := f.Stat()
				if err := errors.Join(statErr, f.Close()); err != nil {
					t.Fatal(err)
				}
				rg = &replayGuard{file: f, fileInfo: info, filePath: path, replaceFn: replaceFn}
				rg.recoverFailedBatchWrite(false, 0, "write")
				if err := rg.ensureAppendFile(); !errors.Is(err, securefile.ErrFileIdentityChanged) {
					t.Fatalf("append after missing-offset recovery = %v, want identity error", err)
				}
			}
			if !errors.Is(rg.persistFatalErr, securefile.ErrFileIdentityChanged) || replacements.Load() != 0 {
				t.Fatalf("fatal error = %v, replace calls = %d", rg.persistFatalErr, replacements.Load())
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != sentinel {
				t.Fatalf("replacement modified: %q, %v", got, err)
			}
			if staged, err := filepath.Glob(filepath.Join(dir, ".rdp-broker-replay-*")); err != nil || len(staged) != 0 {
				t.Fatalf("staged replay files after refusal: %v, %v", staged, err)
			}
		})
	}
}

func TestReplayGuardRejectsInsecureExistingFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "replay.log")
	original := []byte("untrusted data")
	if err := os.WriteFile(path, original, 0o666); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
	}
	rg, err := newReplayGuard([]byte("test-psk"), replayGuardOptions{ReplayFile: path})
	if rg != nil {
		rg.Close()
	}
	if !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("newReplayGuard error = %v, want ErrInsecurePermissions", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("insecure file changed: %q, %v", got, err)
	}
}

func TestLoadReplayLinesRejectsOversizedRecord(t *testing.T) {
	t.Parallel()
	for _, ending := range []string{"", "\n"} {
		line := strings.Repeat("a", maxReplayLineBytes+1) + ending
		rg := &replayGuard{seen: make(map[[12]byte]int64)}
		if err := rg.loadReplayLines([]byte(line), 0); err == nil || !strings.Contains(err.Error(), "line 1: replay entry exceeds max length") {
			t.Fatalf("loadReplayLines error = %v, want oversized record error", err)
		}
	}
}
