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
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	utls "github.com/refraction-networking/utls"
)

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
	if err := os.WriteFile(replayPath, []byte(combined), 0o600); err != nil {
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
	if err := os.WriteFile(replayPath, []byte(fmt.Sprintf("%s %d\n", expiringNonce, expiringTS)), 0o600); err != nil {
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
	data, err := os.ReadFile(replayPath)
	if err != nil {
		t.Fatal(err)
	}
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

	var logBuf bytes.Buffer
	slogger := slog.New(slog.NewTextHandler(&logBuf, nil))

	var compactCalls int
	failFirstCompact := true
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       replayPath,
		CompactThreshold: 2,
		Slog:             slogger,
		compactFn: func(path string) error {
			compactCalls++
			if failFirstCompact && compactCalls == 1 {
				return errors.New("simulated rename failure")
			}
			var buf bytes.Buffer
			if data, rerr := os.ReadFile(path); rerr == nil {
				buf.Write(data)
			}
			return os.WriteFile(path, buf.Bytes(), 0o600)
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
	if compactCalls != 1 {
		t.Fatalf("compactCalls after knock 2 = %d, want 1", compactCalls)
	}
	if !strings.Contains(logBuf.String(), "compaction failed") {
		t.Fatalf("expected compaction failure warning in log, got %q", logBuf.String())
	}

	// Knock 3: must NOT retry compaction on every knock (appendedCount was reset to 0).
	h3 := makeKnock()
	if got := rg.VerifyDetailed(h3); got != knockOK {
		t.Fatalf("knock 3 = %v, want knockOK", got)
	}
	if compactCalls != 1 {
		t.Fatalf("compactCalls after knock 3 = %d, want 1 (must wait for next threshold)", compactCalls)
	}

	// Knock 4: reaches CompactThreshold=2 again -> compaction retries and succeeds.
	h4 := makeKnock()
	if got := rg.VerifyDetailed(h4); got != knockOK {
		t.Fatalf("knock 4 = %v, want knockOK", got)
	}
	if compactCalls != 2 {
		t.Fatalf("compactCalls after knock 4 = %d, want 2", compactCalls)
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
		if ent.Name() != "replay.log" {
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
	tmpPath, err := writeTempFile(dir, ".tmp-durable-*", []byte("new-data"), 0o600)
	if err != nil {
		t.Fatalf("writeTempFile: %v", err)
	}
	if err := replaceFileDurable(tmpPath, dstPath); err != nil {
		t.Fatalf("replaceFileDurable: %v", err)
	}
	gotBytes, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", dstPath, err)
	}
	if string(gotBytes) != "new-data" {
		t.Fatalf("dst content = %q, want %q", string(gotBytes), "new-data")
	}
	if _, err := os.Stat(tmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file %q still exists after replaceFileDurable: err=%v", tmpPath, err)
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
	longTmp, err := writeTempFile(longDir, ".tmp-long-*", []byte("new-long"), 0o600)
	if err != nil {
		t.Fatalf("writeTempFile(longDir): %v", err)
	}
	if err := replaceFileDurable(longTmp, longDst); err != nil {
		t.Fatalf("replaceFileDurable(long path len=%d): %v", len(longDst), err)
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
		var logBuf bytes.Buffer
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
		if !strings.Contains(logBuf.String(), "compaction failed") {
			t.Fatalf("expected compaction failed warning, got %q", logBuf.String())
		}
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

func TestReplayGuardSymlinkDotDotUsesOSParentDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/.. OS-parent resolution applies to non-Windows kernels")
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

	// Make linkDir read-only on non-Windows so lexical filepath.Dir(replayPath)
	// would fail to create temp files in linkDir, whereas OS-order rawParentDir
	// resolves to realDir.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(linkDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(linkDir, 0o700) })
	}

	rawReplayPath := sym + string(filepath.Separator) + ".." + string(filepath.Separator) + "replay.log"
	psk := []byte("symlink-dotdot-replay-psk")
	rg, err := newReplayGuard(psk, replayGuardOptions{
		ReplayFile:       rawReplayPath,
		CompactThreshold: 1,
	})
	if err != nil {
		t.Fatalf("newReplayGuard(%q): %v", rawReplayPath, err)
	}
	defer rg.Close()

	h := testClientHelloHandshake(t, "")
	tok, err := proto.GenerateKnock(psk, h)
	if err != nil {
		t.Fatal(err)
	}
	copy(h[6:38], tok)
	if got := rg.VerifyDetailed(h); got != knockOK {
		t.Fatalf("VerifyDetailed = %v, want knockOK", got)
	}
	rg.Close()

	if _, err := os.Stat(filepath.Join(realDir, "replay.log")); err != nil {
		t.Fatalf("expected replay ledger at OS parent %s: %v", filepath.Join(realDir, "replay.log"), err)
	}
	if _, err := os.Stat(filepath.Join(linkDir, "replay.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected replay ledger in lexical parent %s: err=%v", filepath.Join(linkDir, "replay.log"), err)
	}
}
