package systemd

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"golang.org/x/sys/unix"
)

func genHandoffTestCert(t *testing.T, dir string) (certPath, keyPath, pin string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return certPath, keyPath, "sha256:" + hex.EncodeToString(sum[:])
}

func TestSystemdDrainingHandoffHelper(t *testing.T) {
	if os.Getenv(successorEnv) != "1" {
		t.Skip("helper process only")
	}
	modeBytes, err := os.ReadFile(os.Getenv("REPRO_MODE_FILE"))
	if err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(string(modeBytes)) != "succeed" {
		os.Exit(1)
	}
	dir := os.Getenv("REPRO_WORK_DIR")
	cfg := server.Config{
		ListenAddr:   os.Getenv("REPRO_LISTEN_ADDR"),
		CertFile:     filepath.Join(dir, "cert.pem"),
		KeyFile:      filepath.Join(dir, "key.pem"),
		PSK:          []byte("repro-zero-downtime-psk-0123456789"),
		AllowPrivate: true,
		ReplayFile:   filepath.Join(dir, "replay.log"),
		StateFile:    filepath.Join(dir, "server-daemon.json"),
		AdminAddr:    "127.0.0.1:0",
		Logger:       log.New(io.Discard, "", 0),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := Run(ctx, cfg, nil); err != nil {
		os.Exit(3)
	}
}

func TestFailedReloadRetainsDrainingGenerations(t *testing.T) {
	work := t.TempDir()
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(work, "run")
	if err := os.Mkdir(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, pin := genHandoffTestCert(t, work)
	modeFile := filepath.Join(work, "mode")
	notifySock := filepath.Join(work, "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: notifySock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	readyCh := make(chan struct{}, 4)
	mainPIDCh := make(chan int, 4)
	go func() {
		buf := make([]byte, 4096)
		oob := make([]byte, 4096)
		for {
			n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
			if err != nil {
				return
			}
			if oobn > 0 {
				if scms, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
					for _, scm := range scms {
						if fds, err := unix.ParseUnixRights(&scm); err == nil {
							for _, fd := range fds {
								_ = unix.Close(fd)
							}
						}
					}
				}
			}
			for _, line := range strings.Split(string(buf[:n]), "\n") {
				if line == "READY=1" {
					readyCh <- struct{}{}
				} else if strings.HasPrefix(line, "MAINPID=") {
					if pid, err := strconv.Atoi(strings.TrimPrefix(line, "MAINPID=")); err == nil {
						mainPIDCh <- pid
					}
				}
			}
		}
	}()

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	t.Setenv("NOTIFY_SOCKET", notifySock)
	t.Setenv("RUNTIME_DIRECTORY", runtimeDir)
	t.Setenv("MAINPID", strconv.Itoa(os.Getpid()))
	t.Setenv("REPRO_MODE_FILE", modeFile)
	t.Setenv("REPRO_WORK_DIR", work)
	t.Setenv("REPRO_LISTEN_ADDR", listenAddr)

	psk := []byte("repro-zero-downtime-psk-0123456789")
	cfg := server.Config{
		ListenAddr:   listenAddr,
		CertFile:     certPath,
		KeyFile:      keyPath,
		PSK:          psk,
		AllowPrivate: true,
		ReplayFile:   filepath.Join(work, "replay.log"),
		StateFile:    filepath.Join(work, "server-daemon.json"),
		AdminAddr:    "127.0.0.1:0",
		Logger:       log.New(io.Discard, "", 0),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(ctx, cfg, []string{"-test.run=^TestSystemdDrainingHandoffHelper$"})
	}()

	select {
	case <-readyCh:
	case err := <-runDone:
		t.Fatalf("Run exited before READY=1: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for READY=1")
	}

	pins, err := proto.ParseCertPins(pin)
	if err != nil {
		t.Fatal(err)
	}
	cl := client.New(client.Config{
		ServerAddr: listenAddr,
		PSK:        psk,
		CertPins:   pins,
		SOCKSAddr:  "127.0.0.1:0",
		PoolSize:   1,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	stream, err := cl.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("client.DialContext: %v", err)
	}
	reader := bufio.NewReader(stream)
	roundtrip := func(msg string) {
		t.Helper()
		_ = stream.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(stream, msg+"\n"); err != nil {
			t.Fatalf("stream write %q: %v", msg, err)
		}
		got, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(got) != msg {
			t.Fatalf("stream read got=%q err=%v want=%q", got, err, msg)
		}
	}
	roundtrip("gen1-initial")

	if err := os.WriteFile(modeFile, []byte("fail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Reload(); err == nil {
		t.Fatal("expected Reload #1 to fail")
	}
	roundtrip("gen1-after-failed-reload")

	if err := os.WriteFile(modeFile, []byte("succeed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Reload(); err != nil {
		t.Fatalf("Reload #2 failed: %v", err)
	}
	select {
	case successorPID := <-mainPIDCh:
		t.Cleanup(func() {
			if successorPID > 1 {
				_ = syscall.Kill(successorPID, syscall.SIGTERM)
			}
		})
	case <-time.After(5 * time.Second):
		t.Fatal("did not receive MAINPID from Reload #2")
	}

	select {
	case err := <-runDone:
		t.Fatalf("Run returned early while gen1 draining stream was still open: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	roundtrip("gen1-still-alive-after-handoff")
	_ = stream.Close()
	_ = cl.Close()
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit after draining stream closed and context canceled")
	}
}
