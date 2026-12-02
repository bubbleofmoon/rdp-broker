param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Resolve-GoBin {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return }
    if ($env:LOCALAPPDATA) {
        $fallback = Join-Path $env:LOCALAPPDATA "go-sdk\go\bin"
        if (Test-Path (Join-Path $fallback "go.exe")) {
            $env:PATH = "$fallback;$env:PATH"
            return
        }
    }
    throw "go not found on PATH or under `$env:LOCALAPPDATA\go-sdk\go\bin"
}

function Get-FreeTCPPort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = $l.LocalEndpoint.Port
    $l.Stop()
    return $p
}

function Wait-LogMatch {
    param(
        [string]$Path,
        [string]$Pattern,
        [int]$Attempts = 60,
        [int]$DelayMs = 100
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        Start-Sleep -Milliseconds $DelayMs
        if (Test-Path $Path) {
            $txt = Get-Content $Path -Raw -ErrorAction SilentlyContinue
            if ($txt -and $txt -match $Pattern) {
                return $Matches
            }
        }
    }
    $dump = if (Test-Path $Path) { Get-Content $Path -Raw -ErrorAction SilentlyContinue } else { "<missing>" }
    throw "Timed out waiting for pattern '$Pattern' in $Path. Logs:`n$dump"
}

function Stop-TrackedProcess {
    param($Proc)
    if ($Proc -and -not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
        try { $Proc.WaitForExit(3000) | Out-Null } catch {}
    }
}

function Wait-FileExists {
    param(
        [string]$Path,
        [int]$Attempts = 60,
        [int]$DelayMs = 100
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        if (Test-Path $Path) {
            $txt = Get-Content $Path -Raw -ErrorAction SilentlyContinue
            if ($txt -and $txt.Trim().Length -gt 0) {
                return $txt
            }
        }
        Start-Sleep -Milliseconds $DelayMs
    }
    throw "Timed out waiting for non-empty file $Path"
}

Resolve-GoBin

$repoRoot = Split-Path -Parent $PSScriptRoot
$modDir = if (Test-Path (Join-Path $repoRoot "go.mod")) { $repoRoot } else { Join-Path $repoRoot "rdp-broker" }
$binDir = Join-Path $modDir "bin"

if (-not $SkipBuild) {
    Write-Host "[smoke] building Windows and Linux amd64 binaries..."
    Push-Location $modDir
    try {
        New-Item -ItemType Directory -Force -Path $binDir | Out-Null
        $targets = @(
            @{ GOOS = "windows"; GOARCH = "amd64"; Out = "bin/rdp-broker-server.exe"; Pkg = "./cmd/server" },
            @{ GOOS = "windows"; GOARCH = "amd64"; Out = "bin/rdp-broker-client.exe"; Pkg = "./cmd/client" },
            @{ GOOS = "linux";   GOARCH = "amd64"; Out = "bin/rdp-broker-server-linux-amd64"; Pkg = "./cmd/server" },
            @{ GOOS = "linux";   GOARCH = "amd64"; Out = "bin/rdp-broker-client-linux-amd64"; Pkg = "./cmd/client" }
        )
        foreach ($t in $targets) {
            $env:GOOS = $t.GOOS
            $env:GOARCH = $t.GOARCH
            & go build -o $t.Out $t.Pkg
            if ($LASTEXITCODE -ne 0) { throw "go build $($t.Out) failed with exit $LASTEXITCODE" }
        }
    }
    finally {
        Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
        Pop-Location
    }
}

$tmp = Join-Path $env:TEMP ("rdp-broker-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$procs = @()
$savedEnvPSK = $env:RDP_BROKER_PSK
$savedEnvLink = $env:RDP_BROKER_LINK

try {
    $helperSrc = @'
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Strict xrdp-like decoy X.224 CC (dst-ref=0xabcd, flags=0x01, PROTOCOL_HYBRID=0x02).
var decoyCC = []byte{
	0x03, 0x00, 0x00, 0x13,
	0x0e, 0xd0, 0x00, 0x00, 0xab, 0xcd, 0x00,
	0x02, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
}

var win11CR = []byte{
	0x03, 0x00, 0x00, 0x13,
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00,
}

func main() {
	if len(os.Args) < 2 {
		fatalf("usage: helper <subcmd> ...")
	}
	switch os.Args[1] {
	case "gen-cert":
		runGenCert(os.Args[2], os.Args[3])
	case "origin":
		runOrigin(os.Args[2])
	case "decoy":
		runDecoy(os.Args[2], os.Args[3], os.Args[4])
	case "probe-decoy":
		runProbeDecoy(os.Args[2], os.Args[3])
	case "tap":
		runTap(os.Args[2], os.Args[3], os.Args[4])
	case "replay-probe":
		runReplayProbe(os.Args[2], os.Args[3])
	default:
		fatalf("unknown subcmd %q", os.Args[1])
	}
}

func fatalf(f string, args ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", args...)
	os.Exit(1)
}

func certPin(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func runGenCert(certPath, keyPath string) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatalf("gen key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "WIN-DECOY-PARITY"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		fatalf("write key: %v", err)
	}
	fmt.Println(certPin(der))
}

func runOrigin(addr string) {
	var hits atomic.Int64
	payload := bytes.Repeat([]byte("R"), 65536)
	http.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	http.HandleFunc("/__down", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if n <= 0 {
			n = 65536
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			chunk := int64(len(payload))
			if n < chunk {
				chunk = n
			}
			_, _ = w.Write(payload[:chunk])
			n -= chunk
		}
	})
	http.HandleFunc("/__up", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_hits" {
			fmt.Fprintf(w, "%d", hits.Load())
			return
		}
		hits.Add(1)
		fmt.Fprintf(w, "smoke-ok:%s", r.URL.Path)
	})
	if err := http.ListenAndServe(addr, nil); err != nil {
		fatalf("origin: %v", err)
	}
}

func readTPKT(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x03 {
		return nil, fmt.Errorf("bad TPKT version %x", hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if n < 4 || n > 4096 {
		return nil, fmt.Errorf("bad TPKT len %d", n)
	}
	pdu := make([]byte, n)
	copy(pdu, hdr[:])
	if _, err := io.ReadFull(r, pdu[4:]); err != nil {
		return nil, err
	}
	return pdu, nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func runDecoy(addr, certPath, keyPath string) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		fatalf("load decoy cert: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatalf("decoy listen: %v", err)
	}
	fmt.Fprintf(os.Stderr, "DECOY_READY %s\n", ln.Addr())
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var splicedCount atomic.Int64
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			cr, err := readTPKT(c)
			if err != nil || len(cr) < 6 || cr[5] != 0xe0 {
				return
			}
			if _, err := c.Write(decoyCC); err != nil {
				return
			}
			var peek [5]byte
			if _, err := io.ReadFull(c, peek[:]); err != nil {
				// Authenticated tunnel connections close the idle decoy socket here.
				return
			}
			n := splicedCount.Add(1)
			fmt.Fprintf(os.Stderr, "DECOY_SPLICED_CLIENTHELLO=%d\n", n)
			tc := tls.Server(&prefixConn{Conn: c, prefix: peek[:]}, tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			_, _ = tc.Write([]byte("SMOKE-DECOY-OK"))
			_, _ = io.Copy(io.Discard, tc)
		}(c)
	}
}

func buildCookieCR() []byte {
	var pdu []byte
	pdu = append(pdu, 0x03, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00)
	pdu = append(pdu, []byte("Cookie: mstshash=smoke\r\n")...)
	pdu = append(pdu, 0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00)
	binary.BigEndian.PutUint16(pdu[2:4], uint16(len(pdu)))
	pdu[4] = byte(len(pdu) - 5)
	return pdu
}

func runProbeDecoy(addr, wantPin string) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fatalf("probe dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write(buildCookieCR()); err != nil {
		fatalf("probe write CR: %v", err)
	}
	cc, err := readTPKT(c)
	if err != nil {
		fatalf("probe read CC: %v", err)
	}
	if !bytes.Equal(cc, decoyCC) {
		fatalf("probe CC mismatch: got %x, want %x", cc, decoyCC)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		fatalf("probe TLS handshake: %v", err)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		fatalf("probe got no peer certs")
	}
	gotPin := certPin(certs[0].Raw)
	if gotPin != wantPin {
		fatalf("decoy cert pin mismatch: got %s, want %s", gotPin, wantPin)
	}
	marker := make([]byte, len("SMOKE-DECOY-OK"))
	if _, err := io.ReadFull(tc, marker); err != nil {
		fatalf("read decoy marker: %v", err)
	}
	if string(marker) != "SMOKE-DECOY-OK" {
		fatalf("unexpected decoy marker %q", marker)
	}
	fmt.Printf("PARITY_OK pin=%s\n", gotPin)
}

func runTap(listenAddr, targetAddr, outPath string) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fatalf("tap listen: %v", err)
	}
	fmt.Fprintf(os.Stderr, "TAP_READY %s\n", ln.Addr())
	var once sync.Once
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			b, err := net.Dial("tcp", targetAddr)
			if err != nil {
				return
			}
			defer b.Close()
			capture := false
			once.Do(func() { capture = true })
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				if !capture {
					_, _ = io.Copy(b, c)
					return
				}
				var buf bytes.Buffer
				tmp := make([]byte, 4096)
				saved := false
				for {
					n, rerr := c.Read(tmp)
					if n > 0 {
						if !saved {
							buf.Write(tmp[:n])
							if data := buf.Bytes(); len(data) >= len(win11CR)+5 && data[len(win11CR)] == 0x16 {
								recLen := int(binary.BigEndian.Uint16(data[len(win11CR)+3 : len(win11CR)+5]))
								if len(data) >= len(win11CR)+5+recLen {
									hello := data[len(win11CR) : len(win11CR)+5+recLen]
									_ = os.WriteFile(outPath, hello, 0o600)
									saved = true
								}
							}
						}
						if _, werr := b.Write(tmp[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, b)
			}()
			wg.Wait()
		}(c)
	}
}

func runReplayProbe(addr, helloPath string) {
	hello, err := os.ReadFile(helloPath)
	if err != nil {
		fatalf("read captured hello: %v", err)
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fatalf("replay dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write(win11CR); err != nil {
		fatalf("replay write CR: %v", err)
	}
	cc, err := readTPKT(c)
	if err != nil {
		fatalf("replay read CC: %v", err)
	}
	if !bytes.Equal(cc, decoyCC) {
		fatalf("replay CC mismatch: %x", cc)
	}
	if _, err := c.Write(hello); err != nil {
		fatalf("replay write ClientHello: %v", err)
	}
	// The spliced decoy responds with a TLS ServerHello record (0x16, type 0x02).
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		fatalf("replay read ServerHello hdr: %v", err)
	}
	if hdr[0] != 0x16 {
		fatalf("replay expected TLS ServerHello record (0x16), got %#02x", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c, body); err != nil {
		fatalf("replay read ServerHello body: %v", err)
	}
	if len(body) < 1 || body[0] != 0x02 {
		fatalf("replay expected Handshake ServerHello (0x02), got %#02x", body[0])
	}
	fmt.Println("REPLAY_SPLICED_TO_DECOY")
}
'@

    $helperGo = Join-Path $tmp "smoke_helper.go"
    $helperExe = Join-Path $tmp "smoke_helper.exe"
    Set-Content -Path $helperGo -Value $helperSrc -Encoding UTF8
    & go build -o $helperExe $helperGo
    if ($LASTEXITCODE -ne 0) { throw "build smoke helper failed" }

    $srvExe = Join-Path $binDir "rdp-broker-server.exe"
    $clientExe = Join-Path $binDir "rdp-broker-client.exe"

    # 0. Verify -version metadata output and exit code 0 on both compiled binaries.
    $srvVerOut = (& $srvExe -version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $srvVerOut -notmatch '^rdp-broker-server\s+\S+\s+\(commit\s+\S+,\s+built\s+\S+\)$') {
        throw "rdp-broker-server -version failed (exit=$LASTEXITCODE): $srvVerOut"
    }
    $cliVerOut = (& $clientExe -version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $cliVerOut -notmatch '^rdp-broker-client\s+\S+\s+\(commit\s+\S+,\s+built\s+\S+\)$') {
        throw "rdp-broker-client -version failed (exit=$LASTEXITCODE): $cliVerOut"
    }

    # 0b. Explicit PSK fail-closed check: server and client must exit non-zero without PSK/link.
    Remove-Item Env:RDP_BROKER_PSK, Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    $noPskPort = Get-FreeTCPPort
    $ErrorActionPreference = "Continue"
    $srvNoPskOut = (& $srvExe -listen "127.0.0.1:$noPskPort" "-fallback=" "-replay-file=" 2>&1 | Out-String).Trim()
    $srvNoPskExit = $LASTEXITCODE
    $cliNoPskOut = (& $clientExe -doctor -server "127.0.0.1:$noPskPort" -insecure 2>&1 | Out-String).Trim()
    $cliNoPskExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($srvNoPskExit -eq 0) {
        throw "rdp-broker-server unexpectedly exited 0 without PSK: $srvNoPskOut"
    }
    if ($cliNoPskExit -eq 0) {
        throw "rdp-broker-client unexpectedly exited 0 without PSK: $cliNoPskOut"
    }

    $targetPort = Get-FreeTCPPort
    $decoyPort = Get-FreeTCPPort
    $srv1Port = Get-FreeTCPPort
    $tapPort = Get-FreeTCPPort
    $socks1Port = Get-FreeTCPPort

    $pOrigin = Start-Process -FilePath $helperExe -ArgumentList @("origin", "127.0.0.1:$targetPort") -WorkingDirectory $tmp -NoNewWindow -PassThru
    $procs += $pOrigin

    # 1. Shared-cert decoy parity + -psk-file / RDP_BROKER_PSK + TCP SOCKS5 proxy + -replay-file across restart
    $sharedCert = Join-Path $tmp "shared-cert.pem"
    $sharedKey = Join-Path $tmp "shared-key.pem"
    $sharedPin = (& $helperExe gen-cert $sharedCert $sharedKey).Trim()
    if ($LASTEXITCODE -ne 0 -or $sharedPin -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "gen-cert failed: $sharedPin"
    }

    $decoyOut = Join-Path $tmp "decoy.out"
    $decoyErr = Join-Path $tmp "decoy.err"
    $pDecoy = Start-Process -FilePath $helperExe -ArgumentList @("decoy", "127.0.0.1:$decoyPort", $sharedCert, $sharedKey) -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $decoyOut -RedirectStandardError $decoyErr
    $procs += $pDecoy
    Wait-LogMatch -Path $decoyErr -Pattern 'DECOY_READY' | Out-Null

    $pskFile = Join-Path $tmp "smoke.psk"
    Set-Content -Path $pskFile -Value "smoke-v3-secret-psk" -Encoding ASCII
    $replayFile = Join-Path $tmp "rdp-broker-replay.log"

    $srv1Out = Join-Path $tmp "srv1.out"
    $srv1Err = Join-Path $tmp "srv1.err"
    $srv1Args = @("-listen", "127.0.0.1:$srv1Port", "-fallback", "127.0.0.1:$decoyPort", "-cert", $sharedCert, "-key", $sharedKey, "-psk-file", $pskFile, "-replay-file", $replayFile, "-allow-private")
    $pSrv1 = Start-Process -FilePath (Join-Path $binDir "rdp-broker-server.exe") -ArgumentList $srv1Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $srv1Out -RedirectStandardError $srv1Err
    $procs += $pSrv1
    $m = Wait-LogMatch -Path $srv1Err -Pattern 'cert_pin=(sha256:[0-9a-f]{64})'
    if ($m[1] -ne $sharedPin) {
        throw "Server logged cert_pin=$($m[1]), expected sharedPin=$sharedPin"
    }

    $parityOut = (& $helperExe probe-decoy "127.0.0.1:$srv1Port" $sharedPin).Trim()
    if ($LASTEXITCODE -ne 0 -or $parityOut -notmatch 'PARITY_OK') {
        throw "Shared-cert decoy parity probe failed: $parityOut"
    }

    $capturedHello = Join-Path $tmp "captured-hello.bin"
    $tapOut = Join-Path $tmp "tap.out"
    $tapErr = Join-Path $tmp "tap.err"
    $pTap = Start-Process -FilePath $helperExe -ArgumentList @("tap", "127.0.0.1:$tapPort", "127.0.0.1:$srv1Port", $capturedHello) -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $tapOut -RedirectStandardError $tapErr
    $procs += $pTap
    Wait-LogMatch -Path $tapErr -Pattern 'TAP_READY' | Out-Null

    # Client loads secret purely via RDP_BROKER_PSK env var (no -psk / -psk-file flag).
    $env:RDP_BROKER_PSK = "smoke-v3-secret-psk"
    $cli1Out = Join-Path $tmp "cli1.out"
    $cli1Err = Join-Path $tmp "cli1.err"
    $cli1Args = @("-server", "127.0.0.1:$tapPort", "-socks", "127.0.0.1:$socks1Port", "-pin", $sharedPin)
    $pCli1 = Start-Process -FilePath (Join-Path $binDir "rdp-broker-client.exe") -ArgumentList $cli1Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $cli1Out -RedirectStandardError $cli1Err
    $procs += $pCli1
    Wait-LogMatch -Path $cli1Err -Pattern 'transport=TCP' | Out-Null

    $rSingle = & curl.exe -sS --max-time 8 --socks5-hostname "127.0.0.1:$socks1Port" "http://127.0.0.1:$targetPort/tcp-smoke"
    if ($LASTEXITCODE -ne 0 -or $rSingle -ne "smoke-ok:/tcp-smoke") {
        throw "TCP SOCKS5 GET failed: exit=$LASTEXITCODE body=$rSingle"
    }
    if (-not (Test-Path $capturedHello)) {
        throw "Tap did not capture ClientHello bytes"
    }
    if (-not (Test-Path $replayFile) -or (Get-Item $replayFile).Length -eq 0) {
        throw "Replay file was not persisted: $replayFile"
    }

    Stop-TrackedProcess $pCli1
    Stop-TrackedProcess $pTap
    Stop-TrackedProcess $pSrv1

    # Restart server on the same -replay-file and verify exact ClientHello replay is rejected & spliced to decoy.
    $srv1bOut = Join-Path $tmp "srv1b.out"
    $srv1bErr = Join-Path $tmp "srv1b.err"
    $pSrv1b = Start-Process -FilePath (Join-Path $binDir "rdp-broker-server.exe") -ArgumentList $srv1Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $srv1bOut -RedirectStandardError $srv1bErr
    $procs += $pSrv1b
    Wait-LogMatch -Path $srv1bErr -Pattern 'cert_pin=sha256:[0-9a-f]{64}' | Out-Null

    $replayOut = (& $helperExe replay-probe "127.0.0.1:$srv1Port" $capturedHello).Trim()
    if ($LASTEXITCODE -ne 0 -or $replayOut -notmatch 'REPLAY_SPLICED_TO_DECOY') {
        throw "Replay probe across restart failed: $replayOut"
    }
    Wait-LogMatch -Path $srv1bErr -Pattern 'unauthenticated/replayed connection' | Out-Null
    Wait-LogMatch -Path $decoyErr -Pattern 'DECOY_SPLICED_CLIENTHELLO=2' | Out-Null

    Stop-TrackedProcess $pSrv1b
    Stop-TrackedProcess $pDecoy
    Remove-Item Env:RDP_BROKER_PSK -ErrorAction SilentlyContinue

    # 2. Default-deny private egress ACL (without -allow-private) + auto-persisted certs
    $srv2Port = Get-FreeTCPPort
    $socksDenyPort = Get-FreeTCPPort
    $srv2Out = Join-Path $tmp "srv2.out"
    $srv2Err = Join-Path $tmp "srv2.err"
    $srv2Args = @("-listen", "127.0.0.1:$srv2Port", "-fallback=", "-replay-file=", "-psk", "smoke-v3-acl-psk")
    $pSrv2 = Start-Process -FilePath (Join-Path $binDir "rdp-broker-server.exe") -ArgumentList $srv2Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $srv2Out -RedirectStandardError $srv2Err
    $procs += $pSrv2
    $m2 = Wait-LogMatch -Path $srv2Err -Pattern 'cert_pin=(sha256:[0-9a-f]{64})'
    $autoPin = $m2[1]
    if (-not (Test-Path (Join-Path $tmp "rdp-broker-cert.pem"))) { throw "Missing auto-persisted rdp-broker-cert.pem" }
    if (-not (Test-Path (Join-Path $tmp "rdp-broker-key.pem"))) { throw "Missing auto-persisted rdp-broker-key.pem" }

    $cliDenyOut = Join-Path $tmp "cli-deny.out"
    $cliDenyErr = Join-Path $tmp "cli-deny.err"
    $cliDenyArgs = @("-server", "127.0.0.1:$srv2Port", "-socks", "127.0.0.1:$socksDenyPort", "-psk", "smoke-v3-acl-psk", "-pin", $autoPin)
    $pCliDeny = Start-Process -FilePath (Join-Path $binDir "rdp-broker-client.exe") -ArgumentList $cliDenyArgs -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $cliDenyOut -RedirectStandardError $cliDenyErr
    $procs += $pCliDeny
    Wait-LogMatch -Path $cliDenyErr -Pattern 'transport=TCP' | Out-Null

    $hitsBefore = [int](& curl.exe -sS --max-time 5 "http://127.0.0.1:$targetPort/_hits")
    $ErrorActionPreference = "Continue"
    $denyBody = (& curl.exe -s --max-time 5 --socks5-hostname "127.0.0.1:$socksDenyPort" "http://127.0.0.1:$targetPort/denied")
    $denyExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($denyExit -eq 0) {
        throw "Default-deny ACL unexpectedly allowed loopback egress: $denyBody"
    }
    Wait-LogMatch -Path $srv2Err -Pattern 'egress blocked for non-public IP' | Out-Null
    $hitsAfter = [int](& curl.exe -sS --max-time 5 "http://127.0.0.1:$targetPort/_hits")
    if ($hitsAfter -ne $hitsBefore) {
        throw "Loopback origin hit count increased ($hitsBefore -> $hitsAfter) under default-deny ACL"
    }

    Stop-TrackedProcess $pCliDeny
    Stop-TrackedProcess $pSrv2

    # 3. Opt-in -allow-private + server -admin + runtime state file + POST /api/v1/link + client -doctor / -daemon / -stop + mismatched -pin rejection
    $srv3Port = Get-FreeTCPPort
    $admin3Port = Get-FreeTCPPort
    $socks3Port = Get-FreeTCPPort
    $socksDaemonPort = Get-FreeTCPPort
    $socksBadPort = Get-FreeTCPPort
    $srv3StateFile = Join-Path $tmp "server-daemon.json"

    $srv3Out = Join-Path $tmp "srv3.out"
    $srv3Err = Join-Path $tmp "srv3.err"
    $srv3Args = @("-listen", "127.0.0.1:$srv3Port", "-fallback=", "-replay-file=", "-psk", "smoke-v3-acl-psk", "-allow-private", "-admin", "127.0.0.1:$admin3Port", "-state-file", $srv3StateFile)
    $pSrv3 = Start-Process -FilePath $srvExe -ArgumentList $srv3Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $srv3Out -RedirectStandardError $srv3Err
    $procs += $pSrv3
    $m3 = Wait-LogMatch -Path $srv3Err -Pattern 'cert_pin=(sha256:[0-9a-f]{64})'
    if ($m3[1] -ne $autoPin) {
        throw "Auto-persisted cert pin changed across restart: $($m3[1]) != $autoPin"
    }

    $srv3StateRaw = Wait-FileExists -Path $srv3StateFile
    if ($srv3StateRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Server runtime state file leaked secrets: $srv3StateRaw"
    }
    $srv3State = $srv3StateRaw | ConvertFrom-Json
    if ($srv3State.pid -ne $pSrv3.Id -or $srv3State.admin_addr -ne "127.0.0.1:$admin3Port" -or [string]::IsNullOrWhiteSpace($srv3State.token) -or [string]::IsNullOrWhiteSpace($srv3State.started_at)) {
        throw "Unexpected server runtime state JSON: $srv3StateRaw"
    }

    $srv3Exe = $srvExe

    # Verify -print-link -> RDP_BROKER_LINK -> -doctor and -speedtest end-to-end.
    Push-Location $tmp
    try {
        $printedLink = (& $srv3Exe -print-link "127.0.0.1:$srv3Port" -psk "smoke-v3-acl-psk" | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-server -print-link failed (exit=$LASTEXITCODE):`n$printedLink"
        }
    }
    finally {
        Pop-Location
    }
    $expectedLinkRegex = "^rdpbroker://smoke-v3-acl-psk@127\.0\.0\.1:$srv3Port\?pin=[0-9a-f]{64}$"
    if ($printedLink -notmatch $expectedLinkRegex) {
        throw "Unexpected -print-link output: $printedLink"
    }

    $env:RDP_BROKER_LINK = $printedLink
    Remove-Item Env:RDP_BROKER_PSK -ErrorAction SilentlyContinue
    try {
        $linkDoctorOut = (& $clientExe -doctor | Out-String)
        if ($LASTEXITCODE -ne 0 -or $linkDoctorOut -notmatch 'result: PASS') {
            throw "rdp-broker-client -doctor via RDP_BROKER_LINK failed (exit=$LASTEXITCODE):`n$linkDoctorOut"
        }

        $speedOut = (& $clientExe -speedtest -speedtest-bytes 65536 -speedtest-latency-url "http://127.0.0.1:$targetPort/generate_204" -speedtest-dl-url "http://127.0.0.1:$targetPort/__down?bytes={bytes}" -speedtest-ul-url "http://127.0.0.1:$targetPort/__up" | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-client -speedtest failed (exit=$LASTEXITCODE):`n$speedOut"
        }
        foreach ($want in @('1\. Latency', 'MB/s', 'Mbps', 'result: PASS')) {
            if ($speedOut -notmatch $want) {
                throw "rdp-broker-client -speedtest output missing '$want':`n$speedOut"
            }
        }
    }
    finally {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    }

    # Verify rdp-broker-client -doctor passes on healthy server and fails non-zero on bad cert pin.
    $doctorPassOut = (& $clientExe -doctor -server "127.0.0.1:$srv3Port" -psk "smoke-v3-acl-psk" -pin $autoPin | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "rdp-broker-client -doctor on healthy server failed (exit=$LASTEXITCODE):`n$doctorPassOut"
    }
    foreach ($want in @('\[PASS\] 1\. TCP Dial', '\[PASS\] 4\. Knock \+ Session Grant', '\[SKIP\] 5\. SOCKS5 Target Dial', 'result: PASS')) {
        if ($doctorPassOut -notmatch $want) {
            throw "rdp-broker-client -doctor output missing '$want':`n$doctorPassOut"
        }
    }

    $badPin = "sha256:" + ("0" * 64)
    $ErrorActionPreference = "Continue"
    $doctorFailOut = (& $clientExe -doctor -server "127.0.0.1:$srv3Port" -psk "smoke-v3-acl-psk" -pin $badPin | Out-String)
    $doctorFailExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($doctorFailExit -eq 0) {
        throw "rdp-broker-client -doctor with bad cert pin unexpectedly exited 0:`n$doctorFailOut"
    }
    foreach ($want in @('\[FAIL\] 3\. uTLS \+ Cert Pin', [regex]::Escape($autoPin), [regex]::Escape($badPin), 'result: FAIL')) {
        if ($doctorFailOut -notmatch $want) {
            throw "rdp-broker-client -doctor bad-pin output missing '$want':`n$doctorFailOut"
        }
    }

    $cli3Out = Join-Path $tmp "cli3.out"
    $cli3Err = Join-Path $tmp "cli3.err"
    $cli3Args = @("-server", "127.0.0.1:$srv3Port", "-socks", "127.0.0.1:$socks3Port", "-psk", "smoke-v3-acl-psk", "-pin", $autoPin)
    $pCli3 = Start-Process -FilePath $clientExe -ArgumentList $cli3Args -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $cli3Out -RedirectStandardError $cli3Err
    $procs += $pCli3
    Wait-LogMatch -Path $cli3Err -Pattern 'transport=TCP' | Out-Null

    # Verify rdp-broker-server -admin token-gated POST /api/v1/link, secret-free status/logs, and /debug/pprof/ 404 gating without -pprof.
    $linkUnauthBody = Join-Path $tmp "link-unauth.body"
    $linkUnauthStatus = (& curl.exe -s -o $linkUnauthBody -w "%{http_code}" --max-time 5 -X POST -H "Content-Type: application/json" -d "{}" "http://127.0.0.1:$admin3Port/api/v1/link").Trim()
    if ($LASTEXITCODE -ne 0 -or $linkUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated POST /api/v1/link, got status=$linkUnauthStatus (exit=$LASTEXITCODE)"
    }
    $linkAuthBody = Join-Path $tmp "link-auth.body"
    $linkAuthStatus = (& curl.exe -s -o $linkAuthBody -w "%{http_code}" --max-time 5 -X POST -H "Authorization: Bearer $($srv3State.token)" -H "Content-Type: application/json" -d "{}" "http://127.0.0.1:$admin3Port/api/v1/link").Trim()
    if ($LASTEXITCODE -ne 0 -or $linkAuthStatus -ne "200") {
        $errBody = if (Test-Path $linkAuthBody) { Get-Content -Raw $linkAuthBody } else { "" }
        throw "Expected HTTP 200 for authenticated POST /api/v1/link, got status=$linkAuthStatus (exit=$LASTEXITCODE): $errBody"
    }
    $linkAuthJson = (Get-Content -Raw $linkAuthBody) | ConvertFrom-Json
    if ($linkAuthJson.link -ne $printedLink) {
        throw "POST /api/v1/link returned '$($linkAuthJson.link)', expected '$printedLink'"
    }

    $adminStatusRaw = (& curl.exe -sS --max-time 5 "http://127.0.0.1:$admin3Port/api/v1/status" | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "GET /api/v1/status failed with exit $LASTEXITCODE"
    }
    $adminStatus = $adminStatusRaw | ConvertFrom-Json
    if ($adminStatus.cert_pin -ne $autoPin) {
        throw "Admin /api/v1/status cert_pin=$($adminStatus.cert_pin), expected $autoPin"
    }
    if (-not $adminStatus.link_available -or $adminStatus.public_host -ne "127.0.0.1") {
        throw "Admin /api/v1/status missing expected link_available/public_host: $adminStatusRaw"
    }
    if ($adminStatusRaw -match 'smoke-v3-acl-psk|rdpbroker://' -or ($adminStatus.PSObject.Properties.Name -contains 'psk')) {
        throw "Admin /api/v1/status leaked secret: $adminStatusRaw"
    }
    $adminLogsRaw = (& curl.exe -sS --max-time 5 "http://127.0.0.1:$admin3Port/api/v1/logs?limit=50" | Out-String)
    if ($LASTEXITCODE -ne 0 -or $adminLogsRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Admin /api/v1/logs failed or leaked secret (exit=$LASTEXITCODE)"
    }
    $pprofDiscard = Join-Path $tmp "pprof.body"
    $pprofNoFlagUnauthStatus = (& curl.exe -s -o $pprofDiscard -w "%{http_code}" --max-time 5 "http://127.0.0.1:$admin3Port/debug/pprof/").Trim()
    if ($LASTEXITCODE -ne 0 -or $pprofNoFlagUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated /debug/pprof/ without -pprof, got status=$pprofNoFlagUnauthStatus (exit=$LASTEXITCODE)"
    }
    $pprofStatus = (& curl.exe -s -o $pprofDiscard -w "%{http_code}" --max-time 5 -H "Authorization: Bearer $($srv3State.token)" "http://127.0.0.1:$admin3Port/debug/pprof/").Trim()
    if ($LASTEXITCODE -ne 0 -or $pprofStatus -ne "404") {
        throw "Expected HTTP 404 for authenticated /debug/pprof/ without -pprof, got status=$pprofStatus (exit=$LASTEXITCODE)"
    }

    # Verify -admin + -pprof: unauthenticated /debug/pprof/ returns 401, authenticated returns 200, and /debug/pprof/cmdline returns 404.
    $srvPprofPort = Get-FreeTCPPort
    $adminPprofPort = Get-FreeTCPPort
    $pprofStateFile = Join-Path $tmp "server-pprof.json"
    $srvPprofOut = Join-Path $tmp "srv-pprof.out"
    $srvPprofErr = Join-Path $tmp "srv-pprof.err"
    $srvPprofArgs = @("-listen", "127.0.0.1:$srvPprofPort", "-fallback=", "-replay-file=", "-psk", "smoke-v3-acl-psk", "-admin", "127.0.0.1:$adminPprofPort", "-state-file", $pprofStateFile, "-pprof")
    $pSrvPprof = Start-Process -FilePath $srvExe -ArgumentList $srvPprofArgs -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $srvPprofOut -RedirectStandardError $srvPprofErr
    $procs += $pSrvPprof
    Wait-LogMatch -Path $srvPprofErr -Pattern 'admin endpoint listening' | Out-Null
    $pprofState = (Wait-FileExists -Path $pprofStateFile) | ConvertFrom-Json
    $pprofUnauthStatus = (& curl.exe -s -o $pprofDiscard -w "%{http_code}" --max-time 5 "http://127.0.0.1:$adminPprofPort/debug/pprof/").Trim()
    if ($LASTEXITCODE -ne 0 -or $pprofUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated /debug/pprof/, got status=$pprofUnauthStatus (exit=$LASTEXITCODE)"
    }
    $pprofAuthStatus = (& curl.exe -s -o $pprofDiscard -w "%{http_code}" --max-time 5 -H "Authorization: Bearer $($pprofState.token)" "http://127.0.0.1:$adminPprofPort/debug/pprof/").Trim()
    if ($LASTEXITCODE -ne 0 -or $pprofAuthStatus -ne "200") {
        throw "Expected HTTP 200 for authenticated /debug/pprof/, got status=$pprofAuthStatus (exit=$LASTEXITCODE)"
    }
    $pprofCmdlineStatus = (& curl.exe -s -o $pprofDiscard -w "%{http_code}" --max-time 5 -H "Authorization: Bearer $($pprofState.token)" "http://127.0.0.1:$adminPprofPort/debug/pprof/cmdline").Trim()
    if ($LASTEXITCODE -ne 0 -or $pprofCmdlineStatus -ne "404") {
        throw "Expected HTTP 404 for /debug/pprof/cmdline, got status=$pprofCmdlineStatus (exit=$LASTEXITCODE)"
    }
    Stop-TrackedProcess $pSrvPprof

    $rAllow = & curl.exe -sS --max-time 8 --socks5-hostname "127.0.0.1:$socks3Port" "http://127.0.0.1:$targetPort/allow-private"
    if ($LASTEXITCODE -ne 0 -or $rAllow -ne "smoke-ok:/allow-private") { throw "Allow-private SOCKS5 GET failed: exit=$LASTEXITCODE body=$rAllow" }

    # Verify rdp-broker-client -daemon startup, zero-secret runtime state file, SOCKS5 proxy, and -stop lifecycle.
    $cliDaemonStateFile = Join-Path $tmp "client-daemon.json"
    $cliDaemonOut = Join-Path $tmp "cli-daemon.out"
    $cliDaemonErr = Join-Path $tmp "cli-daemon.err"
    $env:RDP_BROKER_LINK = $printedLink
    try {
        $cliDaemonArgs = @("-daemon", "-socks", "127.0.0.1:$socksDaemonPort", "-state-file", $cliDaemonStateFile)
        $pDaemon = Start-Process -FilePath $clientExe -ArgumentList $cliDaemonArgs -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $cliDaemonOut -RedirectStandardError $cliDaemonErr
        $procs += $pDaemon
    }
    finally {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    }
    Wait-LogMatch -Path $cliDaemonErr -Pattern 'transport=TCP' | Out-Null
    $cliDaemonStateRaw = Wait-FileExists -Path $cliDaemonStateFile
    if ($cliDaemonStateRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Client daemon runtime state file leaked secrets: $cliDaemonStateRaw"
    }
    $cliDaemonState = $cliDaemonStateRaw | ConvertFrom-Json
    if ($cliDaemonState.pid -ne $pDaemon.Id -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.admin_addr) -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.token) -or
        $cliDaemonState.socks_addr -ne "127.0.0.1:$socksDaemonPort" -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.started_at)) {
        throw "Unexpected client daemon runtime state JSON: $cliDaemonStateRaw"
    }

    $cliAdminUnauthStatus = (& curl.exe -s -o (Join-Path $tmp "cli-unauth.body") -w "%{http_code}" --max-time 5 "http://$($cliDaemonState.admin_addr)/api/v1/status").Trim()
    if ($LASTEXITCODE -ne 0 -or $cliAdminUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated client daemon /api/v1/status, got $cliAdminUnauthStatus"
    }
    $cliAdminStatusRaw = (& curl.exe -sS --max-time 5 -H "Authorization: Bearer $($cliDaemonState.token)" "http://$($cliDaemonState.admin_addr)/api/v1/status" | Out-String)
    if ($LASTEXITCODE -ne 0 -or $cliAdminStatusRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Client daemon GET /api/v1/status failed or leaked secrets (exit=$LASTEXITCODE)"
    }

    $rDaemon = & curl.exe -sS --max-time 8 --socks5-hostname "127.0.0.1:$socksDaemonPort" "http://127.0.0.1:$targetPort/daemon-smoke"
    if ($LASTEXITCODE -ne 0 -or $rDaemon -ne "smoke-ok:/daemon-smoke") {
        throw "Daemon SOCKS5 GET failed: exit=$LASTEXITCODE body=$rDaemon"
    }

    $stopOut = (& $clientExe -stop -state-file $cliDaemonStateFile | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "rdp-broker-client -stop failed (exit=$LASTEXITCODE): $stopOut"
    }
    if (-not $pDaemon.WaitForExit(5000)) {
        throw "Client daemon did not exit cleanly within 5s after -stop"
    }
    if (Test-Path $cliDaemonStateFile) {
        throw "Client daemon runtime state file was not removed on -stop: $cliDaemonStateFile"
    }

    $ErrorActionPreference = "Continue"
    $stopAgainOut = (& $clientExe -stop -state-file $cliDaemonStateFile 2>&1 | Out-String).Trim()
    $stopAgainExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($stopAgainExit -eq 0) {
        throw "Expected non-zero exit when running -stop with no daemon running, got 0: $stopAgainOut"
    }

    $badOut = Join-Path $tmp "bad.out"
    $badErr = Join-Path $tmp "bad.err"
    $badArgs = @("-server", "127.0.0.1:$srv3Port", "-socks", "127.0.0.1:$socksBadPort", "-psk", "smoke-v3-acl-psk", "-pin", $badPin)
    $pBad = Start-Process -FilePath $clientExe -ArgumentList $badArgs -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $badOut -RedirectStandardError $badErr
    $procs += $pBad

    Start-Sleep -Milliseconds 700
    $ErrorActionPreference = "Continue"
    $badBody = (& curl.exe -s --max-time 5 --socks5-hostname "127.0.0.1:$socksBadPort" "http://127.0.0.1:$targetPort/bad-pin")
    $badExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($badExit -eq 0) { throw "Mismatched pin unexpectedly succeeded: $badBody" }
    Wait-LogMatch -Path $badErr -Pattern 'pin mismatch' -Attempts 20 -DelayMs 50 | Out-Null

    Write-Host "[smoke] PASS shared_pin=$sharedPin auto_pin=$autoPin no_psk_exit=$srvNoPskExit/$cliNoPskExit tcp_get=$rSingle replay=SPLICED_TO_DECOY acl_deny_exit=$denyExit doctor_fail_exit=$doctorFailExit link_speedtest=PASS admin_link=200 admin_pprof=$pprofStatus pprof_auth=$pprofUnauthStatus/$pprofAuthStatus/$pprofCmdlineStatus allow_get=$rAllow daemon_get=$rDaemon daemon_stop_again_exit=$stopAgainExit bad_pin_exit=$badExit"
}
finally {
    if ($null -eq $savedEnvPSK) {
        Remove-Item Env:RDP_BROKER_PSK -ErrorAction SilentlyContinue
    } else {
        $env:RDP_BROKER_PSK = $savedEnvPSK
    }
    if ($null -eq $savedEnvLink) {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    } else {
        $env:RDP_BROKER_LINK = $savedEnvLink
    }
    foreach ($p in $procs) {
        Stop-TrackedProcess $p
    }
    Start-Sleep -Milliseconds 200
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
