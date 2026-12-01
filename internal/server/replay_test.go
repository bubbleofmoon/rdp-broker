package server

import (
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

	// 5. persist_error (close underlying file handle so append fails)
	rg.mu.Lock()
	_ = rg.file.Close()
	rg.mu.Unlock()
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
