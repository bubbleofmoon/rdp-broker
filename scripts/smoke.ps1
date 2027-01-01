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

function Wait-TcpPort {
    param(
        [string]$HostName = "127.0.0.1",
        [int]$Port,
        [int]$Attempts = 40,
        [int]$DelayMs = 75
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        $c = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $c.BeginConnect($HostName, $Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(150, $false) -and $c.Connected) {
                $c.EndConnect($iar)
                return
            }
        }
        catch {
        }
        finally {
            $c.Dispose()
        }
        Start-Sleep -Milliseconds $DelayMs
    }
    throw "Timed out waiting for TCP listener ${HostName}:$Port"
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

function Assert-OwnerOnlyWindowsAcl {
    param(
        [string]$TargetPath,
        [switch]$IsDirectory
    )
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentUserSid = $identity.User.Value
    $currentUserName = $identity.Name

    $icaclsLines = @(& icacls.exe $TargetPath 2>&1)
    $icaclsText = ($icaclsLines | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "icacls.exe failed on ${TargetPath}:`n$icaclsText"
    }
    if ($icaclsText -match '\(I\)|BUILTIN\\Users|Everyone|Authenticated Users') {
        throw "Unexpected inherited or broad ACE on ${TargetPath}:`n$icaclsText"
    }

    $escapedPath = [regex]::Escape($TargetPath)
    $escapedUser = [regex]::Escape($currentUserName)
    $escapedSid = [regex]::Escape($currentUserSid)
    $sawAce = $false
    foreach ($rawLine in $icaclsLines) {
        $line = [string]$rawLine
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*Successfully processed \d+ files') { continue }
        $acePart = ($line -replace "^$escapedPath\s*", "").Trim()
        if ([string]::IsNullOrWhiteSpace($acePart)) { continue }
        $sawAce = $true
        if ($acePart -notmatch "^(?i)(?:$escapedUser|\*$escapedSid):") {
            throw "Non-owner ACE '$acePart' found on ${TargetPath}:`n$icaclsText"
        }
    }
    if (-not $sawAce) {
        throw "No ACE lines found in icacls output for ${TargetPath}:`n$icaclsText"
    }

    $acl = if ($IsDirectory) {
        [System.IO.Directory]::GetAccessControl($TargetPath)
    } else {
        [System.IO.File]::GetAccessControl($TargetPath)
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "DACL inheritance is enabled on $TargetPath"
    }
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    if ($rules.Count -eq 0) {
        throw "Empty DACL on $TargetPath"
    }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
            $rule.IsInherited -or
            $rule.IdentityReference.Value -ne $currentUserSid) {
            throw "Unexpected ACE ($($rule.IdentityReference.Value), inherited=$($rule.IsInherited), type=$($rule.AccessControlType)) on $TargetPath"
        }
    }
}

function Set-OwnerOnlyWinFileAcl {
    param([string]$Path)
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.SetOwner([System.Security.Principal.WindowsIdentity]::GetCurrent().User)
    $sec.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    [System.IO.File]::SetAccessControl($Path, $sec)
}

function Set-OwnerOnlyWinDirAcl {
    param([string]$Path)
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    [System.IO.Directory]::SetAccessControl($Path, $sec)
}

# Keep the local TLS identity and bearer token in stdin, never the helper's argv.
function Invoke-SmokeAdminRequest {
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [string]$Token,
        [Parameter(Mandatory=$true)][string]$CertPin,
        [string]$ClientIdentity,
        [string]$Method = "GET",
        [string]$Body = "",
        [switch]$ExpectIdentityRejection
    )
    $requestJson = @{
        Uri = $Uri
        Token = $Token
        CertPin = $CertPin
        ClientIdentity = $ClientIdentity
        Method = $Method
        Body = $Body
        ExpectIdentityRejection = [bool]$ExpectIdentityRejection
    } | ConvertTo-Json -Compress
    # Write directly to the pipe. Windows PowerShell can prepend a BOM
    # or apply the host's OEM encoding when using a native pipeline.
    $utf8 = [Text.UTF8Encoding]::new($false)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $helperExe
    $start.Arguments = "admin-request"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.StandardOutputEncoding = $utf8
    $helper = [Diagnostics.Process]::Start($start)
    try {
        $response = $helper.StandardOutput.ReadToEndAsync()
        $payload = $utf8.GetBytes($requestJson)
        $stream = $helper.StandardInput.BaseStream
        $stream.Write($payload, 0, $payload.Length)
        $stream.Close()
        if (-not $helper.WaitForExit(15000)) {
            $helper.Kill()
            throw "Smoke admin request timed out for $Uri"
        }
        if ($helper.ExitCode -ne 0) { throw "Smoke admin request failed for $Uri" }
        return ($response.Result | ConvertFrom-Json)
    }
    finally {
        $helper.Dispose()
    }
}

function Assert-AdminRuntimeStateTLS {
    param($State, [string]$Path)
    Assert-OwnerOnlyWindowsAcl -TargetPath $Path
    if ($State.admin_scheme -ne "https" -or
        $State.cert_pin -notmatch '^sha256:[0-9a-f]{64}$' -or
        $State.client_identity -notmatch '-----BEGIN CERTIFICATE-----' -or
        $State.client_identity -notmatch '-----BEGIN PRIVATE KEY-----') {
        throw "Runtime state did not contain the protected local HTTPS identity: $Path"
    }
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
            @{ GOOS = "linux";   GOARCH = "amd64"; Out = "bin/rdp-broker-client-linux-amd64"; Pkg = "./cmd/client" },
            @{ GOOS = "windows"; GOARCH = "amd64"; Out = "bin/rdp-broker.exe"; Pkg = "./cmd/rdp-broker" },
            @{ GOOS = "windows"; GOARCH = "amd64"; Out = "bin/rdp-broker-background.exe"; Pkg = "./cmd/rdp-broker-background"; Ldflags = "-H=windowsgui" },
            @{ GOOS = "linux";   GOARCH = "amd64"; Out = "bin/rdp-broker-linux-amd64"; Pkg = "./cmd/rdp-broker" }
        )
        foreach ($t in $targets) {
            $env:GOOS = $t.GOOS
            $env:GOARCH = $t.GOARCH
            if ($t.Ldflags) {
                & go build -ldflags $t.Ldflags -o $t.Out $t.Pkg
            } else {
                & go build -o $t.Out $t.Pkg
            }
            if ($LASTEXITCODE -ne 0) { throw "go build $($t.Out) failed with exit $LASTEXITCODE" }
        }
    }
    finally {
        Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
        Pop-Location
    }
}

# Executable fixtures need a trusted parent chain, including on systems
# where TEMP is writable by additional users.
$tmp = Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) ("rdp-broker-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
Set-OwnerOnlyWinDirAcl -Path $tmp
$procs = @()
$savedEnvPSK = $env:RDP_BROKER_PSK
$savedEnvLink = $env:RDP_BROKER_LINK
$savedAppData = $env:APPDATA
$savedLocalAppData = $env:LOCALAPPDATA
$savedPath = $env:PATH
$savedSchLog = $env:SMOKE_SCHTASKS_LOG
$savedSchState = $env:SMOKE_SCHTASKS_STATE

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
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	if len(os.Args) > 1 && os.Args[1] == "-verify-release" {
		if err := os.WriteFile("verifier-ran", []byte(filepath.Base(os.Args[0])), 0o600); err != nil {
			os.Exit(1)
		}
		if len(os.Args) != 4 || os.Args[2] != "example/project" || os.Args[3] != "v1.2.3" || os.Getenv("RDP_BROKER_LINK") != "" || os.Getenv("RDP_BROKER_PSK") != "" {
			os.Exit(2)
		}
		manifest, err := os.ReadFile("SHA256SUMS.txt")
		bundle, bundleErr := os.ReadFile("SHA256SUMS.txt.sigstore.json")
		if err != nil || bundleErr != nil || fmt.Sprintf("%x", sha256.Sum256(manifest)) != string(bundle) {
			os.Exit(3)
		}
		return
	}
	if strings.EqualFold(filepath.Base(os.Args[0]), "schtasks.exe") {
		runSchtasksShim()
		return
	}
	if strings.EqualFold(filepath.Base(os.Args[0]), "rdp-broker-client.exe") || strings.EqualFold(filepath.Base(os.Args[0]), "rdp-broker.exe") {
		if marker := os.Getenv("SMOKE_DECOY_MARKER"); marker != "" {
			_ = os.WriteFile(marker, []byte("decoy-exe"), 0o600)
		}
		return
	}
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
	case "admin-request":
		runAdminRequest()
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

func runAdminRequest() {
	var in struct {
		URI                     string
		Token                   string
		CertPin                 string
		ClientIdentity          string
		Method                  string
		Body                    string
		ExpectIdentityRejection bool
	}
	// .NET Framework's Process.Start can write the console encoding's
	// UTF-8 preamble before StandardInput.BaseStream is accessible.
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		fatalf("failed to read bounded admin request")
	}
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef,0xbb,0xbf}), &in); err != nil {
		fatalf("invalid admin request input (%T)", err)
	}
	if !strings.HasPrefix(in.URI, "https://") || len(in.CertPin) != len("sha256:")+64 {
		fatalf("admin request requires HTTPS and a certificate pin")
	}
	var serverVerified atomic.Bool
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Authenticate the server by its exact certificate pin.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || certPin(state.PeerCertificates[0].Raw) != in.CertPin {
				return fmt.Errorf("admin server certificate pin mismatch")
			}
			serverVerified.Store(true)
			return nil
		},
	}
	if in.ExpectIdentityRejection {
		if in.ClientIdentity != "" || in.Token == "" {
			fatalf("negative identity test needs a bearer token and no TLS identity")
		}
	} else {
		identity := []byte(in.ClientIdentity)
		pair, err := tls.X509KeyPair(identity, identity)
		if err != nil {
			fatalf("invalid admin client identity")
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(in.Method, in.URI, strings.NewReader(in.Body))
	if err != nil {
		fatalf("invalid admin HTTP request")
	}
	if in.Token != "" {
		req.Header.Set("Authorization", "Bearer " + in.Token)
	}
	if in.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if in.ExpectIdentityRejection {
		if err == nil {
			resp.Body.Close()
			fatalf("admin TLS accepted a request without a client certificate")
		}
		if !serverVerified.Load() || !strings.Contains(err.Error(), "tls: certificate required") {
			fatalf("expected pinned-server TLS certificate-required alert, got %v", err)
		}
		fmt.Println("{\"Status\":\"TLS_REJECTED\",\"Body\":\"\"}")
		return
	}
	if err != nil {
		fatalf("admin HTTP request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		fatalf("could not read bounded admin response")
	}
	out := struct {
		Status string
		Body   string
	}{strconv.Itoa(resp.StatusCode), string(body)}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fatalf("encode admin response: %v", err)
	}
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

func runSchtasksShim() {
	logPath := os.Getenv("SMOKE_SCHTASKS_LOG")
	statePath := os.Getenv("SMOKE_SCHTASKS_STATE")
	if logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			fmt.Fprintf(f, "argv:%s\n", strings.Join(os.Args[1:], " "))
			_ = f.Close()
		}
	}
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch strings.ToLower(os.Args[1]) {
	case "/query":
		raw, err := os.ReadFile(statePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: The system cannot find the file specified.")
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(raw)
	case "/create":
		var xmlPath string
		for i := 2; i+1 < len(os.Args); i++ {
			if strings.EqualFold(os.Args[i], "/xml") {
				xmlPath = os.Args[i+1]
			}
		}
		raw, err := os.ReadFile(xmlPath)
		if err != nil {
			fatalf("schtasks shim read %s: %v", xmlPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
			fatalf("schtasks shim mkdir: %v", err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			fatalf("schtasks shim write: %v", err)
		}
	case "/delete":
		if _, err := os.Stat(statePath); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: The system cannot find the file specified.")
			os.Exit(1)
		}
		_ = os.Remove(statePath)
	case "/run":
		if _, err := os.Stat(statePath); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: The system cannot find the file specified.")
			os.Exit(1)
		}
	default:
		os.Exit(1)
	}
}
'@

    $helperGo = Join-Path $tmp "smoke_helper.go"
    $helperExe = Join-Path $tmp "smoke_helper.exe"
    Set-Content -Path $helperGo -Value $helperSrc -Encoding UTF8
    & go build -o $helperExe $helperGo
    if ($LASTEXITCODE -ne 0) { throw "build smoke helper failed" }

    $srvExe = Join-Path $binDir "rdp-broker-server.exe"
    $clientExe = Join-Path $binDir "rdp-broker-client.exe"
    $unifiedExe = Join-Path $binDir "rdp-broker.exe"
    $backgroundExe = Join-Path $binDir "rdp-broker-background.exe"

    # 0. Verify -version metadata output and exit code 0 on the console binaries.
    $srvVerOut = (& $srvExe -version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $srvVerOut -notmatch '^rdp-broker-server\s+\S+\s+\(commit\s+\S+,\s+built\s+\S+\)$') {
        throw "rdp-broker-server -version failed (exit=$LASTEXITCODE): $srvVerOut"
    }
    $cliVerOut = (& $clientExe -version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $cliVerOut -notmatch '^rdp-broker-client\s+\S+\s+\(commit\s+\S+,\s+built\s+\S+\)$') {
        throw "rdp-broker-client -version failed (exit=$LASTEXITCODE): $cliVerOut"
    }
    $unifiedVerOut = (& $unifiedExe -version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $unifiedVerOut -notmatch '^rdp-broker\s+\S+\s+\(commit\s+\S+,\s+built\s+\S+\)$') {
        throw "rdp-broker -version failed (exit=$LASTEXITCODE): $unifiedVerOut"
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
    Set-OwnerOnlyWinFileAcl -Path $sharedKey

    $decoyOut = Join-Path $tmp "decoy.out"
    $decoyErr = Join-Path $tmp "decoy.err"
    $pDecoy = Start-Process -FilePath $helperExe -ArgumentList @("decoy", "127.0.0.1:$decoyPort", $sharedCert, $sharedKey) -WorkingDirectory $tmp -NoNewWindow -PassThru -RedirectStandardOutput $decoyOut -RedirectStandardError $decoyErr
    $procs += $pDecoy
    Wait-LogMatch -Path $decoyErr -Pattern 'DECOY_READY' | Out-Null

    $pskFile = Join-Path $tmp "smoke.psk"
    Set-Content -Path $pskFile -Value "smoke-v3-secret-psk" -Encoding ASCII
    Set-OwnerOnlyWinFileAcl -Path $pskFile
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

    # Ignore curlrc and inherited NO_PROXY. An explicit nonmatching host works
    # even in PowerShell 5.1, which drops empty native arguments. Direct probes use "*".
    $rSingle = & curl.exe -q --noproxy "unused.invalid" -sS --max-time 8 --socks5-hostname "127.0.0.1:$socks1Port" "http://127.0.0.1:$targetPort/tcp-smoke"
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

    $hitsBefore = [int](& curl.exe -q --noproxy "*" -sS --max-time 5 "http://127.0.0.1:$targetPort/_hits")
    $ErrorActionPreference = "Continue"
    $denyBody = (& curl.exe -q --noproxy "unused.invalid" -s --max-time 5 --socks5-hostname "127.0.0.1:$socksDenyPort" "http://127.0.0.1:$targetPort/denied")
    $denyExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($denyExit -eq 0) {
        throw "Default-deny ACL unexpectedly allowed loopback egress: $denyBody"
    }
    Wait-LogMatch -Path $srv2Err -Pattern 'egress blocked for non-public IP' | Out-Null
    $hitsAfter = [int](& curl.exe -q --noproxy "*" -sS --max-time 5 "http://127.0.0.1:$targetPort/_hits")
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
        throw "Server runtime state file leaked the PSK or connection link"
    }
    $srv3State = $srv3StateRaw | ConvertFrom-Json
    if ($srv3State.pid -ne $pSrv3.Id -or $srv3State.admin_addr -ne "127.0.0.1:$admin3Port" -or [string]::IsNullOrWhiteSpace($srv3State.token) -or [string]::IsNullOrWhiteSpace($srv3State.started_at)) {
        throw "Unexpected server runtime state JSON"
    }
    Assert-AdminRuntimeStateTLS -State $srv3State -Path $srv3StateFile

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

    # Verify both local admin authentication factors, secret-free status/logs, and /debug/pprof/ 404 gating without -pprof.
    $serverNoIdentityStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/status" -CertPin $srv3State.cert_pin -Token $srv3State.token -ExpectIdentityRejection).Status
    if ($serverNoIdentityStatus -ne "TLS_REJECTED") {
        throw "Server admin accepted a connection without a TLS client certificate"
    }
    $linkUnauthStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/link" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity -Method POST -Body "{}").Status
    if ($linkUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated POST /api/v1/link, got status=$linkUnauthStatus"
    }
    $linkAuthResp = Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/link" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity -Token $srv3State.token -Method "POST" -Body "{}"
    $linkAuthStatus = $linkAuthResp.Status
    if ($linkAuthStatus -ne "200") {
        throw "Expected HTTP 200 for authenticated POST /api/v1/link, got status=$($linkAuthStatus): $($linkAuthResp.Body)"
    }
    $linkAuthJson = $linkAuthResp.Body | ConvertFrom-Json
    if ($linkAuthJson.link -ne $printedLink) {
        throw "POST /api/v1/link returned '$($linkAuthJson.link)', expected '$printedLink'"
    }

    $statusUnauthCode = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/status" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity).Status
    if ($statusUnauthCode -ne "401") {
        throw "Expected HTTP 401 for unauthenticated GET /api/v1/status, got status=$statusUnauthCode"
    }
    $adminStatusResp = Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/status" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity -Token $srv3State.token
    if ($adminStatusResp.Status -ne "200") {
        throw "GET /api/v1/status failed with status $($adminStatusResp.Status)"
    }
    $adminStatusRaw = $adminStatusResp.Body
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
    $adminLogsResp = Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/api/v1/logs?limit=50" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity -Token $srv3State.token
    $adminLogsRaw = $adminLogsResp.Body
    if ($adminLogsResp.Status -ne "200" -or $adminLogsRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Admin /api/v1/logs failed or leaked secret (status=$($adminLogsResp.Status))"
    }
    $pprofNoFlagUnauthStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/debug/pprof/" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity).Status
    if ($pprofNoFlagUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated /debug/pprof/ without -pprof, got status=$pprofNoFlagUnauthStatus"
    }
    $pprofStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$admin3Port/debug/pprof/" -CertPin $srv3State.cert_pin -ClientIdentity $srv3State.client_identity -Token $srv3State.token).Status
    if ($pprofStatus -ne "404") {
        throw "Expected HTTP 404 for authenticated /debug/pprof/ without -pprof, got status=$pprofStatus"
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
    Assert-AdminRuntimeStateTLS -State $pprofState -Path $pprofStateFile
    $pprofUnauthStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$adminPprofPort/debug/pprof/" -CertPin $pprofState.cert_pin -ClientIdentity $pprofState.client_identity).Status
    if ($pprofUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated /debug/pprof/, got status=$pprofUnauthStatus"
    }
    $pprofAuthStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$adminPprofPort/debug/pprof/" -CertPin $pprofState.cert_pin -ClientIdentity $pprofState.client_identity -Token $pprofState.token).Status
    if ($pprofAuthStatus -ne "200") {
        throw "Expected HTTP 200 for authenticated /debug/pprof/, got status=$pprofAuthStatus"
    }
    $pprofCmdlineStatus = (Invoke-SmokeAdminRequest -Uri "https://127.0.0.1:$adminPprofPort/debug/pprof/cmdline" -CertPin $pprofState.cert_pin -ClientIdentity $pprofState.client_identity -Token $pprofState.token).Status
    if ($pprofCmdlineStatus -ne "404") {
        throw "Expected HTTP 404 for /debug/pprof/cmdline, got status=$pprofCmdlineStatus"
    }
    Stop-TrackedProcess $pSrvPprof

    $rAllow = & curl.exe -q --noproxy "unused.invalid" -sS --max-time 8 --socks5-hostname "127.0.0.1:$socks3Port" "http://127.0.0.1:$targetPort/allow-private"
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
        throw "Client daemon runtime state file leaked the PSK or connection link"
    }
    $cliDaemonState = $cliDaemonStateRaw | ConvertFrom-Json
    if ($cliDaemonState.pid -ne $pDaemon.Id -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.admin_addr) -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.token) -or
        $cliDaemonState.socks_addr -ne "127.0.0.1:$socksDaemonPort" -or
        [string]::IsNullOrWhiteSpace($cliDaemonState.started_at)) {
        throw "Unexpected client daemon runtime state JSON"
    }
    Assert-AdminRuntimeStateTLS -State $cliDaemonState -Path $cliDaemonStateFile

    $clientStatusUri = "https://$($cliDaemonState.admin_addr)/api/v1/status"
    $clientNoIdentityStatus = (Invoke-SmokeAdminRequest -Uri $clientStatusUri -CertPin $cliDaemonState.cert_pin -Token $cliDaemonState.token -ExpectIdentityRejection).Status
    if ($clientNoIdentityStatus -ne "TLS_REJECTED") {
        throw "Client daemon admin accepted a connection without a TLS client certificate"
    }
    $cliAdminUnauthStatus = (Invoke-SmokeAdminRequest -Uri $clientStatusUri -CertPin $cliDaemonState.cert_pin -ClientIdentity $cliDaemonState.client_identity).Status
    if ($cliAdminUnauthStatus -ne "401") {
        throw "Expected HTTP 401 for unauthenticated client daemon /api/v1/status, got $cliAdminUnauthStatus"
    }
    $cliStatusResp = Invoke-SmokeAdminRequest -Uri $clientStatusUri -CertPin $cliDaemonState.cert_pin -ClientIdentity $cliDaemonState.client_identity -Token $cliDaemonState.token
    $cliAdminStatusRaw = $cliStatusResp.Body
    if ($cliStatusResp.Status -ne "200" -or $cliAdminStatusRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "Client daemon GET /api/v1/status failed or leaked secrets (status=$($cliStatusResp.Status))"
    }

    $rDaemon = & curl.exe -q --noproxy "unused.invalid" -sS --max-time 8 --socks5-hostname "127.0.0.1:$socksDaemonPort" "http://127.0.0.1:$targetPort/daemon-smoke"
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

    Wait-TcpPort -Port $socksBadPort
    $ErrorActionPreference = "Continue"
    $badBody = (& curl.exe -q --noproxy "unused.invalid" -s --max-time 5 --socks5-hostname "127.0.0.1:$socksBadPort" "http://127.0.0.1:$targetPort/bad-pin")
    $badExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = "Stop"
    if ($badExit -eq 0) { throw "Mismatched pin unexpectedly succeeded: $badBody" }
    Wait-LogMatch -Path $badErr -Pattern 'pin mismatch' -Attempts 20 -DelayMs 50 | Out-Null

    # 4. Isolated install-client.ps1 smoke: non-argv link persistence -> -autostart=status -> -Uninstall -Purge.
    $installScript = Join-Path $modDir "contrib\install\install-client.ps1"
    $instRoot = Join-Path $tmp "installer-smoke"
    $instAppData = Join-Path $instRoot "appdata"
    $instLocalAppData = Join-Path $instRoot "localappdata"
    $instDir = Join-Path $instLocalAppData "rdp-broker"
    $smokeSrcDir = Join-Path $instRoot "src"
    $smokeSafeBin = Join-Path $smokeSrcDir "rdp-broker.exe"
    $smokeSafeBackgroundBin = Join-Path $smokeSrcDir "rdp-broker-background.exe"
    $shimDir = Join-Path $instRoot "shim"
    $schLog = Join-Path $instRoot "schtasks.log"
    $schState = Join-Path $instRoot "schtasks.xml"
    New-Item -ItemType Directory -Force -Path $instRoot | Out-Null
    Set-OwnerOnlyWinDirAcl -Path $instRoot
    New-Item -ItemType Directory -Force -Path $instAppData, $instLocalAppData, $shimDir, $smokeSrcDir | Out-Null
    Set-OwnerOnlyWinDirAcl -Path $smokeSrcDir
    # APPDATA and the schtasks shim cannot isolate a machine-wide service or COM Task Scheduler queries.
    # Build the installer fixture with a Go overlay targeting the isolated shim path (and a unique
    # SCM name/registry path on developer machines). Never change the regular binary in bin/.
    $utf8 = [Text.UTF8Encoding]::new($false)
    $replace = @{}
    $shimSchtasks = Join-Path $shimDir 'schtasks.exe'
    $shimSchtasksGo = $shimSchtasks.Replace('\', '\\').Replace('"', '\"')
    $schtasksOverlay = Join-Path $instRoot 'schtasks_windows.go'
    $schtasksOverlayCode = @"
//go:build windows

package autostart

import "context"

func (b *schtasksBackend) queryTaskXMLPlatform(ctx context.Context) (exists bool, enabled bool, xmlText string, err error) {
	return b.queryTaskXMLWithCommand(ctx, "$shimSchtasksGo")
}
"@
    [IO.File]::WriteAllText($schtasksOverlay, $schtasksOverlayCode, $utf8)
    $replace[(Join-Path $modDir 'internal\autostart\schtasks_windows.go')] = $schtasksOverlay
    $isolatedService = $false
    if ((Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\rdp-broker') -or
        (Test-Path -LiteralPath 'HKLM:\SOFTWARE\rdp-broker')) {
        $testService = 'rdp-broker-smoke-' + [guid]::NewGuid().ToString('N')
        $source = Join-Path $modDir 'internal\winservice\storage_windows.go'
        $fixture = Join-Path $instRoot 'storage_windows.go'
        $code = [IO.File]::ReadAllText($source)
        $code = $code.Replace('"rdp-broker"', ('"' + $testService + '"'))
        $code = $code.Replace('`SOFTWARE\rdp-broker`', ('`SOFTWARE\' + $testService + '`'))
        if ($code -notmatch "(?m)^\s*Name\s*=\s*`"$testService`"\s*$" -or
            $code -notmatch "(?m)^\s*storeKey\s*=\s*``SOFTWARE\\$testService``\s*$") {
            throw "Could not isolate the Windows service for the installer smoke fixture"
        }
        [IO.File]::WriteAllText($fixture, $code, $utf8)
        $replace[$source] = $fixture
        $isolatedService = $true
    }
    $overlay = Join-Path $instRoot 'overlay.json'
    [IO.File]::WriteAllText($overlay, (@{ Replace = $replace } | ConvertTo-Json), $utf8)
    Push-Location $modDir
    try {
        & go build "-overlay=$overlay" -o $smokeSafeBin ./cmd/rdp-broker
        if ($LASTEXITCODE) { throw "Isolated Windows smoke fixture build failed" }
        if ($isolatedService) {
            Write-Host "[smoke] Installer fixture isolated from installed Windows service"
        }
    } finally {
        Pop-Location
    }
    Copy-Item -LiteralPath $backgroundExe -Destination $smokeSafeBackgroundBin
    Set-OwnerOnlyWinFileAcl -Path $smokeSafeBin
    Set-OwnerOnlyWinFileAcl -Path $smokeSafeBackgroundBin
    Copy-Item -Force $helperExe (Join-Path $shimDir "schtasks.exe")
    Copy-Item -LiteralPath $helperExe -Destination (Join-Path $shimDir "pinned-app.exe")

    $testConsole = Join-Path $instRoot "test-console.exe"
    & go vet (Join-Path $PSScriptRoot "test_windows_console.go")
    if ($LASTEXITCODE) { throw "Windows dashboard helper vet failed" }
    & go build -o $testConsole (Join-Path $PSScriptRoot "test_windows_console.go")
    if ($LASTEXITCODE) { throw "Windows dashboard helper build failed" }

    $helpText = (Get-Help $installScript -Full | Out-String)
    if ($helpText -match '(?m)\s-Link\b(?!File|Stdin)') {
        throw "install-client.ps1 Get-Help still exposes -Link"
    }

    $env:APPDATA = $instAppData
    $env:LOCALAPPDATA = $instLocalAppData
    $env:PATH = "$shimDir;$savedPath"
    $env:SMOKE_SCHTASKS_LOG = $schLog
    $env:SMOKE_SCHTASKS_STATE = $schState
    $env:RDP_BROKER_LINK = $printedLink
    try {
        if (-not (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\rdp-broker')) {
            # Explicit setup skips discovery. The hosted task repair suite
            # checks normal startup against a real, unrelated registration.
            if ((Get-Command schtasks.exe | Select-Object -First 1).Source -ine (Join-Path $shimDir 'schtasks.exe')) {
                throw "Unexpected Task Scheduler test path"
            }
            & $testConsole $smokeSafeBin "Import a connection link" setup
            if ($LASTEXITCODE) { throw "Explicit setup did not open" }
            if (Test-Path -LiteralPath $schLog) { throw "Setup changed or started a login task" }
        }
        & (Join-Path $PSScriptRoot "test_release_verification.ps1") -Installer $installScript -StageRoot $instRoot
        # Exercise the real Program Files ACL without installing or removing anything there.
        if ($env:ProgramFiles -and (Test-Path -LiteralPath $env:ProgramFiles -PathType Container)) {
            $absentSharedInstall = Join-Path $env:ProgramFiles ("rdp-broker-smoke-" + [guid]::NewGuid().ToString("N"))
            if (Test-Path -LiteralPath $absentSharedInstall) { throw "Shared install smoke path already exists" }
            & $installScript -Uninstall -InstallDir $absentSharedInstall | Out-Null
            if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $absentSharedInstall)) {
                throw "Read-only uninstall check under Program Files failed"
            }
        }

        $sharedTemp = Join-Path $instRoot "shared-temp"
        New-Item -ItemType Directory -Path $sharedTemp | Out-Null
        & icacls.exe $sharedTemp /grant '*S-1-5-32-555:(OI)(CI)(M)' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not set shared TEMP smoke ACL" }
        $previousTemp = $env:TEMP
        $sharedRejected = $false
        try {
            $env:TEMP = $sharedTemp
            & $installScript -Uninstall -InstallDir (Join-Path $sharedTemp "client") | Out-Null
        }
        catch {
            if ($_.Exception.Message -notmatch 'Unsafe directory DACL') { throw }
            $sharedRejected = $true
        }
        finally {
            $env:TEMP = $previousTemp
            $global:LASTEXITCODE = 0
        }
        if (-not $sharedRejected) { throw "Installer accepted a replaceable directory under TEMP" }

        $unsafeSrcDir = Join-Path $instRoot "unsafe-src"
        New-Item -ItemType Directory -Path $unsafeSrcDir | Out-Null
        $unsafeSmokeBin = Join-Path $unsafeSrcDir "rdp-broker-client.exe"
        Copy-Item -LiteralPath $helperExe -Destination $unsafeSmokeBin
        Set-OwnerOnlyWinFileAcl -Path $unsafeSmokeBin
        & icacls.exe $unsafeSmokeBin /grant '*S-1-1-0:(M)' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not set writable local binary smoke ACL" }
        $unsafeSrcMarker = Join-Path $instRoot "unsafe-src-executed"
        $savedDecoyMarker = $env:SMOKE_DECOY_MARKER
        $env:SMOKE_DECOY_MARKER = $unsafeSrcMarker
        $unsafeSrcRejected = $false
        try {
            & $installScript -Binary $unsafeSmokeBin -InstallDir $instDir | Out-Null
        }
        catch {
            if ($_.Exception.Message -notmatch 'Unsafe local client binary DACL') { throw }
            $unsafeSrcRejected = $true
        }
        finally {
            $env:SMOKE_DECOY_MARKER = $savedDecoyMarker
            $global:LASTEXITCODE = 0
        }
        if (-not $unsafeSrcRejected -or (Test-Path -LiteralPath $unsafeSrcMarker) -or (Test-Path -LiteralPath $instDir)) {
            throw "install-client.ps1 failed to reject a writable local executable before fresh install"
        }

        # Ambient RDP_BROKER_LINK without -Autostart/-Start/-LinkStdin must NOT silently persist client.link (ADR-0009).
        & $installScript -Binary $smokeSafeBin -InstallDir $instDir | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "install-client.ps1 (no-autostart) failed with exit $LASTEXITCODE"
        }
        $ambientLinkPath = Join-Path $instAppData "rdp-broker\client.link"
        if (Test-Path $ambientLinkPath) {
            throw "install-client.ps1 silently wrote $ambientLinkPath from ambient RDP_BROKER_LINK without opt-in"
        }

        # -LinkStdin must reject unpinned links before persisting.
        $unpinnedRejected = $false
        try {
            "rdpbroker://smoke-v3-acl-psk@127.0.0.1:$srv3Port" | & $installScript -Binary $smokeSafeBin -InstallDir $instDir -LinkStdin -LinkFile (Join-Path $instRoot "unpinned.link") | Out-Null
            if ($LASTEXITCODE -ne 0) { $unpinnedRejected = $true }
        }
        catch {
            $unpinnedRejected = $true
        }
        if (-not $unpinnedRejected -or (Test-Path (Join-Path $instRoot "unpinned.link"))) {
            throw "install-client.ps1 -LinkStdin accepted unpinned link"
        }

        # -LinkStdin with custom pre-existing -LinkFile dir preserves safe existing dir ACL (ADR-0009) while writing owner-only file ACL.
        $customLinkDir = Join-Path $instRoot "custom-preexisting"
        New-Item -ItemType Directory -Force -Path $customLinkDir | Out-Null
        $beforeCustomAcl = Get-Acl -LiteralPath $customLinkDir
        $customLinkFile = Join-Path $customLinkDir "custom.link"
        $printedLink | & $installScript -Binary $smokeSafeBin -InstallDir $instDir -LinkStdin -LinkFile $customLinkFile | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $customLinkFile)) {
            throw "install-client.ps1 -LinkStdin -LinkFile failed (exit=$LASTEXITCODE)"
        }
        $afterCustomAcl = Get-Acl -LiteralPath $customLinkDir
        if ($afterCustomAcl.Sddl -cne $beforeCustomAcl.Sddl -or $afterCustomAcl.AreAccessRulesProtected -ne $beforeCustomAcl.AreAccessRulesProtected) {
            throw "install-client.ps1 mutated pre-existing safe directory ACL on $customLinkDir (before=$($beforeCustomAcl.Sddl), after=$($afterCustomAcl.Sddl))"
        }
        Assert-OwnerOnlyWindowsAcl -TargetPath $customLinkFile

        # -LinkStdin with newly created custom -LinkFile subdir applies protected owner-only ACLs on new dir + file.
        $newCustomLinkDir = Join-Path $instRoot "custom-created"
        $newCustomLinkFile = Join-Path $newCustomLinkDir "new.link"
        $printedLink | & $installScript -Binary $smokeSafeBin -InstallDir $instDir -LinkStdin -LinkFile $newCustomLinkFile | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $newCustomLinkFile)) {
            throw "install-client.ps1 -LinkStdin -LinkFile (new dir) failed (exit=$LASTEXITCODE)"
        }
        Assert-OwnerOnlyWindowsAcl -TargetPath $newCustomLinkDir -IsDirectory
        Assert-OwnerOnlyWindowsAcl -TargetPath $newCustomLinkFile

        # When PowerShell 7+ (PSEdition Core) is available, verify FileSystemAclExtensions nested-parent ACLs and explicit leading UTF-8 BOM -LinkStdin handling end-to-end.
        $pwshCmd = Get-Command pwsh.exe -ErrorAction SilentlyContinue
        $pwshEdition = ""
        $pwshMajor = 0
        if ($pwshCmd) {
            $prevErr = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $probeLines = @(& $pwshCmd.Source -NoProfile -Command '$PSVersionTable.PSEdition; $PSVersionTable.PSVersion.Major' 2>$null)
                if ($probeLines.Count -ge 2) {
                    $pwshEdition = ([string]$probeLines[0]).Trim()
                    [void][int]::TryParse(([string]$probeLines[1]).Trim(), [ref]$pwshMajor)
                }
            }
            finally {
                $global:LASTEXITCODE = 0
                $ErrorActionPreference = $prevErr
            }
        }
        if ($pwshEdition -eq "Core" -and $pwshMajor -ge 7) {
            & $pwshCmd.Source -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "test_release_verification.ps1") -Installer $installScript -StageRoot $instRoot
            if ($LASTEXITCODE -ne 0) { throw "PowerShell Core release verification fixture failed" }
            $pwshNestedDir1 = Join-Path $instRoot "pwsh-created"
            $pwshNestedDir2 = Join-Path $pwshNestedDir1 "nested"
            $pwshNestedLinkFile = Join-Path $pwshNestedDir2 "new.link"
            $savedOutputEncoding = $global:OutputEncoding
            $global:OutputEncoding = New-Object System.Text.UTF8Encoding($false)
            try {
                ("$([char]0xFEFF)$printedLink") | & $pwshCmd.Source -NoProfile -ExecutionPolicy Bypass -File $installScript -Binary $smokeSafeBin -InstallDir $instDir -LinkStdin -LinkFile $pwshNestedLinkFile | Out-Null
            }
            finally {
                $global:OutputEncoding = $savedOutputEncoding
            }
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path $pwshNestedLinkFile)) {
                throw "install-client.ps1 (pwsh $pwshMajor Core) -LinkStdin -LinkFile failed (exit=$LASTEXITCODE)"
            }
            $pwshSavedBytes = [System.IO.File]::ReadAllBytes($pwshNestedLinkFile)
            if (-not [System.Linq.Enumerable]::SequenceEqual($pwshSavedBytes, (New-Object System.Text.UTF8Encoding($false)).GetBytes($printedLink + "`n"))) {
                throw "install-client.ps1 (pwsh $pwshMajor Core) saved link content mismatch after BOM strip"
            }
            Assert-OwnerOnlyWindowsAcl -TargetPath $pwshNestedDir1 -IsDirectory
            Assert-OwnerOnlyWindowsAcl -TargetPath $pwshNestedDir2 -IsDirectory
            Assert-OwnerOnlyWindowsAcl -TargetPath $pwshNestedLinkFile
        } else {
            Write-Host "[smoke][skip] pwsh.exe 7+ (Core) not runnable; skipping PowerShell 7 ACL smoke check"
        }

        # -Start (implies -Autostart) delegates default client.link creation to rdp-broker -autostart=on and invokes schtasks /Run.
        & $installScript -Binary $smokeSafeBin -InstallDir $instDir -Start | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "install-client.ps1 -Start failed with exit $LASTEXITCODE"
        }
    }
    finally {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    }

    $installedExe = Join-Path $instDir "rdp-broker.exe"
    $installedBackgroundExe = Join-Path $instDir "rdp-broker-background.exe"
    $installedConfDir = Join-Path $instAppData "rdp-broker"
    $installedLink = Join-Path $installedConfDir "client.link"
    if (-not (Test-Path -LiteralPath $installedExe -PathType Leaf) -or
        -not (Test-Path -LiteralPath $installedBackgroundExe -PathType Leaf) -or
        -not (Test-Path -LiteralPath $installedLink -PathType Leaf)) {
        throw "install-client.ps1 did not create the unified client, background launcher and client link"
    }
    if ((Get-FileHash -LiteralPath $installedExe).Hash -ne (Get-FileHash -LiteralPath $smokeSafeBin).Hash -or
        (Get-FileHash -LiteralPath $installedBackgroundExe).Hash -ne (Get-FileHash -LiteralPath $smokeSafeBackgroundBin).Hash) {
        throw "Installed binaries do not match the unified client and background launcher source"
    }
    Assert-OwnerOnlyWindowsAcl -TargetPath $installedConfDir -IsDirectory
    Assert-OwnerOnlyWindowsAcl -TargetPath $installedLink
    $instDoctorOut = (& $installedExe -doctor -link-file $installedLink | Out-String)
    if ($LASTEXITCODE -ne 0 -or $instDoctorOut -notmatch 'result: PASS') {
        throw "installed client -doctor -link-file failed (exit=$LASTEXITCODE):`n$instDoctorOut"
    }
    $instStatusOut = (& $installedExe -autostart=status | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $instStatusOut -notmatch 'autostart: enabled') {
        throw "installed client -autostart=status failed (exit=$LASTEXITCODE): $instStatusOut"
    }
    $schLogRaw = Get-Content -Raw $schLog
    $schXmlBytes = [System.IO.File]::ReadAllBytes($schState)
    if ($schXmlBytes.Length -lt 2 -or $schXmlBytes[0] -ne 0xFF -or $schXmlBytes[1] -ne 0xFE) {
        throw "Task Scheduler registration XML is missing its UTF-16LE BOM"
    }
    $schXmlRaw = Get-Content -Raw $schState
    [xml]$schXml = $schXmlRaw
    $taskNS = New-Object System.Xml.XmlNamespaceManager($schXml.NameTable)
    $taskNS.AddNamespace("task", "http://schemas.microsoft.com/windows/2004/02/mit/task")
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $taskTriggerUser = $schXml.SelectSingleNode("/task:Task/task:Triggers/task:LogonTrigger/task:UserId", $taskNS)
    $taskPrincipalUser = $schXml.SelectSingleNode("/task:Task/task:Principals/task:Principal/task:UserId", $taskNS)
    if ($null -eq $taskTriggerUser -or $null -eq $taskPrincipalUser -or
        $taskTriggerUser.InnerText -ne $currentSid -or $taskPrincipalUser.InnerText -ne $currentSid) {
        throw "Task Scheduler logon trigger and principal must contain the current user SID"
    }
    $taskCommand = $schXml.SelectSingleNode("/task:Task/task:Actions/task:Exec/task:Command", $taskNS)
    if ($null -eq $taskCommand -or $taskCommand.InnerText -ine $installedBackgroundExe) {
        throw "Task Scheduler does not target the installed background launcher"
    }
    if ($schLogRaw -notmatch '(?m)^argv:/Create\b' -or $schLogRaw -notmatch '(?m)^argv:/Run /TN rdp-broker-client$') {
        throw "install-client.ps1 -Start did not execute expected schtasks /Create + /Run calls:`n$schLogRaw"
    }
    if ($schLogRaw -match 'smoke-v3-acl-psk|rdpbroker://' -or $schXmlRaw -match 'smoke-v3-acl-psk|rdpbroker://') {
        throw "autostart task or schtasks argv leaked PSK"
    }
    # Explicit missing -LinkFile with -Autostart must fail closed even when ambient RDP_BROKER_LINK is set.
    $missingCustomLink = Join-Path $instRoot "does-not-exist.link"
    $missingFailed = $false
    $env:RDP_BROKER_LINK = $printedLink
    try {
        & $installScript -Binary $smokeSafeBin -InstallDir $instDir -Autostart -LinkFile $missingCustomLink *>$null
    }
    catch {
        $missingFailed = $true
    }
    finally {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
        $global:LASTEXITCODE = 0
    }
    if (-not $missingFailed -or (Test-Path $missingCustomLink)) {
        throw "install-client.ps1 -Autostart with missing explicit -LinkFile unexpectedly succeeded or created $missingCustomLink"
    }

    # Whitespace/BOM-only RDP_BROKER_LINK with -Autostart must fail closed instead of falling back to existing client.link.
    $blankLinkFailed = $false
    $env:RDP_BROKER_LINK = "$([char]0xFEFF)   "
    try {
        & $installScript -Binary $smokeSafeBin -InstallDir $instDir -Autostart *>$null
    }
    catch {
        $blankLinkFailed = $true
    }
    finally {
        Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
        $global:LASTEXITCODE = 0
    }
    if (-not $blankLinkFailed) {
        throw "install-client.ps1 -Autostart with whitespace/BOM-only RDP_BROKER_LINK unexpectedly succeeded"
    }
    $cacheFile = Join-Path $instDir "update-check.json"
    $sibling = Join-Path $instDir "keep.txt"
    [IO.File]::WriteAllText($cacheFile, "{}")
    # A bare WriteAllText under an elevated token may assign the local
    # Administrators group. Match the real updater's owner and DACL.
    $fileIsUserOwned = (Get-Acl -LiteralPath $cacheFile).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq $currentSid
    Write-Host "[smoke] Cache fixture created with current SID as owner: $fileIsUserOwned"
    if (-not $fileIsUserOwned) {
        $savedRoaming = $env:APPDATA
        try {
            $env:APPDATA = Join-Path $instRoot "empty-roaming"
            & $installScript -InstallDir (Join-Path $instRoot "empty-install") -Uninstall -Purge | Out-Null
            if (-not (Test-Path -LiteralPath $cacheFile)) {
                throw "Uninstaller removed a cache file owned by another principal"
            }
        } finally {
            $env:APPDATA = $savedRoaming
        }
    }
    Set-OwnerOnlyWinFileAcl -Path $cacheFile
    [IO.File]::WriteAllText($sibling, "keep")
    & $installScript -InstallDir $instDir -Uninstall | Out-Null
    if ((Test-Path -LiteralPath $cacheFile) -or [IO.File]::ReadAllText($sibling) -ne "keep") {
        throw "Uninstall must remove only the update cache and leave unrelated files"
    }
    if ($LASTEXITCODE -ne 0 -or (Test-Path $installedExe) -or (Test-Path $installedBackgroundExe) -or (Test-Path $installedConfDir) -or (Test-Path $schState)) {
        throw "install-client.ps1 -Uninstall left binaries, config or task registration behind"
    }

    # Also exercise the script embedded in the current build. The executable
    # can manage a machine-wide registration, so only run this fixture when
    # no actual Windows client service is present.
    if (-not (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\rdp-broker')) {
        Remove-Item -LiteralPath $sibling
        & $installScript -Binary $smokeSafeBin -InstallDir $instDir | Out-Null
        [IO.File]::WriteAllText($cacheFile, "{}")
        Set-OwnerOnlyWinFileAcl -Path $cacheFile
        & $installedExe uninstall --yes | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Embedded Windows uninstaller failed" }
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while ((Test-Path -LiteralPath $instDir) -and [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 100
        }
        if (Test-Path -LiteralPath $instDir) { throw "Embedded Windows uninstaller left the default directory behind" }
    }

    # -Uninstall must not execute a decoy rdp-broker-client (.exe or .cmd) on PATH when $installedExe is absent.
    $decoyWinMarker = Join-Path $instRoot "decoy-win.marker"
    $decoyWinLegacyExe = Join-Path $shimDir "rdp-broker-client.exe"
    $decoyWinLegacyShim = Join-Path $shimDir "rdp-broker-client.cmd"
    $decoyWinExe = Join-Path $shimDir "rdp-broker.exe"
    $decoyWinShim = Join-Path $shimDir "rdp-broker.cmd"
    Copy-Item -Force $helperExe $decoyWinExe
    Copy-Item -Force $helperExe $decoyWinLegacyExe
    Set-Content -Path $decoyWinShim -Value "@echo off`r`necho decoy>`"$decoyWinMarker`"`r`nexit /b 0" -Encoding Ascii
    Copy-Item -Force $decoyWinShim $decoyWinLegacyShim
    $env:SMOKE_DECOY_MARKER = $decoyWinMarker
    try {
        & $installScript -InstallDir $instDir -Uninstall | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "install-client.ps1 -Uninstall with PATH decoy failed (exit=$LASTEXITCODE)"
        }
        if (Test-Path $decoyWinMarker) {
            throw "install-client.ps1 -Uninstall executed decoy rdp-broker-client on PATH"
        }
    }
    finally {
        Remove-Item Env:SMOKE_DECOY_MARKER -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $decoyWinExe, $decoyWinShim, $decoyWinLegacyExe, $decoyWinLegacyShim, $decoyWinMarker -Force -ErrorAction SilentlyContinue
    }

    # Relative -InstallDir must fail closed.
    $relInstallRejected = $false
    try {
        & $installScript -Binary $smokeSafeBin -InstallDir ".\relbin" | Out-Null
        if ($LASTEXITCODE -ne 0) { $relInstallRejected = $true }
    }
    catch {
        $relInstallRejected = $true
    }
    $global:LASTEXITCODE = 0
    if (-not $relInstallRejected) {
        throw "install-client.ps1 unexpectedly accepted relative -InstallDir '.\relbin'"
    }

    # The private staging root must reject junctions before compiling or running code.
    $junctionTarget = Join-Path $tmp "temp-junction-target"
    $junctionTemp = Join-Path $tmp "temp-junction-link"
    New-Item -ItemType Directory -Force -Path $junctionTarget | Out-Null
    & cmd /c mklink /J "`"$junctionTemp`"" "`"$junctionTarget`"" *> $null
    $global:LASTEXITCODE = 0
    if (Test-Path -LiteralPath $junctionTemp) {
        $prevLocalAppData = $env:LOCALAPPDATA
        $unsafeTempRejected = $false
        try {
            $env:LOCALAPPDATA = $junctionTemp
            & $installScript -Binary $smokeSafeBin -InstallDir (Join-Path $tmp "junc-inst") *> $null
            if ($LASTEXITCODE -ne 0) { $unsafeTempRejected = $true }
        }
        catch {
            $unsafeTempRejected = $true
        }
        finally {
            $env:LOCALAPPDATA = $prevLocalAppData
            $global:LASTEXITCODE = 0
            & cmd /c rmdir "`"$junctionTemp`"" *> $null
            Remove-Item -LiteralPath $junctionTarget -Force -ErrorAction SilentlyContinue
        }
        if (-not $unsafeTempRejected) {
            throw "install-client.ps1 accepted junction `$env:LOCALAPPDATA"
        }
    }

    # F-04: -Uninstall -Purge must unlink child junctions as leaf entries without traversing target, and refuse root junction.
    $purgeFakeAppData = Join-Path $tmp "purge-appdata"
    New-Item -ItemType Directory -Force -Path $purgeFakeAppData | Out-Null
    Set-OwnerOnlyWinDirAcl -Path $purgeFakeAppData
    $purgeCfgDir = Join-Path $purgeFakeAppData "rdp-broker"
    $purgeSubJunc = Join-Path $purgeCfgDir "linked-sub"
    $purgeVictimDir = Join-Path $tmp "purge-victim-dir"
    $purgeVictimFile = Join-Path $purgeVictimDir "keep.txt"
    $purgeChildDir = Join-Path $purgeCfgDir "writable-child"
    $purgeChildMarker = Join-Path $purgeChildDir "keep.txt"
    New-Item -ItemType Directory -Force -Path $purgeChildDir, $purgeVictimDir | Out-Null
    Set-OwnerOnlyWinDirAcl -Path $purgeCfgDir
    Set-Content -LiteralPath $purgeChildMarker -Value "keep"
    Set-Content -LiteralPath $purgeVictimFile -Value "keep"

    # Neither the purge root nor its children may use the temp ancestor allowance.
    $purgeAclCases = @(
        @{ Path = $purgeCfgDir; Error = 'Unsafe directory DACL on' }
        @{ Path = $purgeChildDir; Error = 'Refusing to purge writable directory' }
    )
    foreach ($purgeAclCase in $purgeAclCases) {
        $writableDir = $purgeAclCase.Path
        & icacls.exe $writableDir /grant '*S-1-1-0:(M)' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not set writable purge smoke ACL on $writableDir" }
        $prevAppData = $env:APPDATA
        $writablePurgeRejected = $false
        try {
            $env:APPDATA = $purgeFakeAppData
            & $installScript -InstallDir (Join-Path $instRoot "nonexistent-inst") -Uninstall -Purge | Out-Null
        }
        catch {
            $message = $_.Exception.Message
            if ($message -notmatch $purgeAclCase.Error -or $message -notmatch [regex]::Escape((Split-Path -Leaf $writableDir))) {
                throw
            }
            $writablePurgeRejected = $true
        }
        finally {
            $env:APPDATA = $prevAppData
            $global:LASTEXITCODE = 0
            if (Test-Path -LiteralPath $writableDir) { Set-OwnerOnlyWinDirAcl -Path $writableDir }
        }
        if (-not $writablePurgeRejected -or -not (Test-Path -LiteralPath $purgeChildMarker)) {
            throw "install-client.ps1 -Uninstall -Purge did not preserve the writable directory $writableDir"
        }
    }

    & cmd /c mklink /J "`"$purgeSubJunc`"" "`"$purgeVictimDir`"" *> $null
    $global:LASTEXITCODE = 0
    if (Test-Path -LiteralPath $purgeSubJunc) {
        $prevAppData = $env:APPDATA
        try {
            $env:APPDATA = $purgeFakeAppData
            & $installScript -InstallDir (Join-Path $instRoot "nonexistent-inst") -Uninstall -Purge *> $null
            if ($LASTEXITCODE -ne 0) {
                throw "install-client.ps1 -Uninstall -Purge failed with exit $LASTEXITCODE on child junction"
            }
        }
        finally {
            $env:APPDATA = $prevAppData
            $global:LASTEXITCODE = 0
        }
        if (Test-Path -LiteralPath $purgeCfgDir) {
            throw "install-client.ps1 -Uninstall -Purge left $purgeCfgDir behind after unlinking child junction"
        }
        if (-not (Test-Path -LiteralPath $purgeVictimFile)) {
            throw "install-client.ps1 -Uninstall -Purge deleted target through child junction"
        }

        # Root config dir as a junction must be refused without touching target.
        & cmd /c mklink /J "`"$purgeCfgDir`"" "`"$purgeVictimDir`"" *> $null
        $global:LASTEXITCODE = 0
        $rootJuncRejected = $false
        try {
            $env:APPDATA = $purgeFakeAppData
            & $installScript -InstallDir (Join-Path $instRoot "nonexistent-inst") -Uninstall -Purge *> $null
            if ($LASTEXITCODE -ne 0) { $rootJuncRejected = $true }
        }
        catch {
            $rootJuncRejected = $true
        }
        finally {
            $env:APPDATA = $prevAppData
            $global:LASTEXITCODE = 0
        }
        if (-not $rootJuncRejected) {
            throw "install-client.ps1 -Uninstall -Purge unexpectedly accepted root junction config dir"
        }
        if (-not (Test-Path -LiteralPath $purgeVictimFile)) {
            throw "install-client.ps1 -Uninstall -Purge deleted target through root junction"
        }
        & cmd /c rmdir "`"$purgeCfgDir`"" *> $null
        Remove-Item -LiteralPath $purgeFakeAppData, $purgeVictimDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 5. Isolated install-client.sh smoke via WSL (when WSL and Linux client binary are available).
    $linuxClientExe = Join-Path $binDir "rdp-broker-linux-amd64"
    $wslSmokeStatus = "skipped"
    $wslCmd = Get-Command wsl -ErrorAction SilentlyContinue
    if ($wslCmd -and (Test-Path $linuxClientExe)) {
        $prevErr = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & wsl -e true *> $null
        $wslReady = ($LASTEXITCODE -eq 0)
        $global:LASTEXITCODE = 0
        $ErrorActionPreference = $prevErr
        if ($wslReady) {
            $installShWin = Join-Path $modDir "contrib\install\install-client.sh"
            $wslInstallSh = (& wsl -e wslpath -a ($installShWin -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslInstallSh)) {
                throw "wslpath failed for $installShWin"
            }
            $wslLinuxBin = (& wsl -e wslpath -a ($linuxClientExe -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslLinuxBin)) {
                throw "wslpath failed for $linuxClientExe"
            }
            $wslSmokeScript = @'
set -eu
INSTALL_SH="$1"
LINUX_BIN="$2"
LINK_VAL="$3"

WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

export HOME="$WORK/home"
export XDG_CONFIG_HOME="$WORK/cfg"
export XDG_CACHE_HOME="$WORK/cache"
BIN_DIR="$WORK/bin"
SHIM_DIR="$WORK/shim"
export SMOKE_SYSTEMCTL_LOG="$WORK/systemctl.log"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$SHIM_DIR"
mkdir -m 0700 "$WORK/src"
cp "$LINUX_BIN" "$WORK/src/rdp-broker"
LINUX_BIN="$WORK/src/rdp-broker"
chmod 0755 "$LINUX_BIN"

UNSAFE_BIN="$WORK/src/writable-client"
UNSAFE_MARKER="$WORK/writable-client-executed"
cat > "$UNSAFE_BIN" <<'EOS'
#!/bin/sh
: > "$SMOKE_UNSAFE_MARKER"
exit 1
EOS
chmod 0775 "$UNSAFE_BIN"
if SMOKE_UNSAFE_MARKER="$UNSAFE_MARKER" sh "$INSTALL_SH" --binary "$UNSAFE_BIN" --install-dir "$BIN_DIR" > "$WORK/unsafe-install.log" 2>&1; then
  echo "install-client.sh accepted a writable local executable" >&2
  exit 1
fi
grep -q 'group/world-writable local client binary' "$WORK/unsafe-install.log"
[ ! -e "$UNSAFE_MARKER" ] && [ ! -e "$BIN_DIR" ] || {
  echo "install-client.sh failed to reject a writable local executable before fresh install" >&2
  exit 1
}

UNSAFE_TMPDIR="$WORK/unsafe-tmp"
mkdir "$UNSAFE_TMPDIR"
chmod 0777 "$UNSAFE_TMPDIR"
if TMPDIR="$UNSAFE_TMPDIR" sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" > "$WORK/unsafe-tmp.log" 2>&1; then
  echo "install-client.sh accepted an unsafe TMPDIR" >&2
  exit 1
fi
grep -q 'unsafe group/world-writable directory without sticky bit:' "$WORK/unsafe-tmp.log"
[ ! -e "$BIN_DIR" ] && [ -z "$(ls -A "$UNSAFE_TMPDIR")" ] || {
  echo "install-client.sh created staging or install files under an unsafe TMPDIR" >&2
  exit 1
}

cat > "$SHIM_DIR/systemctl" <<'EOS'
#!/bin/sh
set -eu
printf 'argv:%s\n' "$*" >> "$SMOKE_SYSTEMCTL_LOG"
[ "${1:-}" = "--user" ] || exit 1
shift
unit="${2:-rdp-broker-client.service}"
wants="$XDG_CONFIG_HOME/systemd/user/default.target.wants/$unit"
case "${1:-}" in
  daemon-reload|restart)
    exit 0 ;;
  enable)
    mkdir -p "$(dirname "$wants")"
    ln -sf "../$unit" "$wants"
    exit 0 ;;
  disable)
    rm -f "$wants"
    exit 0 ;;
  is-enabled)
    [ -L "$wants" ] && exit 0
    exit 1 ;;
  *)
    exit 1 ;;
esac
EOS
chmod 0755 "$SHIM_DIR/systemctl"
export PATH="$SHIM_DIR:$PATH"

# --link must be rejected.
if sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --link "$LINK_VAL" >/dev/null 2>&1; then
  echo "install-client.sh unexpectedly accepted --link" >&2
  exit 1
fi

# Ambient RDP_BROKER_LINK without opt-in must not write client.link.
RDP_BROKER_LINK="$LINK_VAL" sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" >/dev/null
if [ -e "$XDG_CONFIG_HOME/rdp-broker/client.link" ]; then
  echo "install-client.sh silently created client.link without opt-in" >&2
  exit 1
fi

# Pre-existing safe custom --link-file parent dir preserves 0755 permissions (ADR-0009) while file gets 0600.
CUSTOM_DIR="$WORK/custom_preexisting"
mkdir -p "$CUSTOM_DIR"
chmod 0755 "$CUSTOM_DIR"
CUSTOM_LINK="$CUSTOM_DIR/custom.link"
printf '%s\n' "$LINK_VAL" | sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --link-stdin --link-file "$CUSTOM_LINK" >/dev/null
dir_perm="$(printf '%.10s' "$(ls -ld "$CUSTOM_DIR" | awk '{print $1}')")"
file_perm="$(printf '%.10s' "$(ls -ld "$CUSTOM_LINK" | awk '{print $1}')")"
[ "$dir_perm" = "drwxr-xr-x" ] || { echo "expected preserved 0755 on $CUSTOM_DIR, got $dir_perm" >&2; exit 1; }
[ "$file_perm" = "-rw-------" ] || { echo "expected 0600 on $CUSTOM_LINK, got $file_perm" >&2; exit 1; }

# Newly created custom --link-file parent dir receives 0700 and file receives 0600.
CUSTOM_NEW_DIR="$WORK/custom_new"
CUSTOM_NEW_LINK="$CUSTOM_NEW_DIR/custom.link"
printf '%s\n' "$LINK_VAL" | sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --link-stdin --link-file "$CUSTOM_NEW_LINK" >/dev/null
new_dir_perm="$(printf '%.10s' "$(ls -ld "$CUSTOM_NEW_DIR" | awk '{print $1}')")"
new_file_perm="$(printf '%.10s' "$(ls -ld "$CUSTOM_NEW_LINK" | awk '{print $1}')")"
[ "$new_dir_perm" = "drwx------" ] || { echo "expected 0700 on $CUSTOM_NEW_DIR, got $new_dir_perm" >&2; exit 1; }
[ "$new_file_perm" = "-rw-------" ] || { echo "expected 0600 on $CUSTOM_NEW_LINK, got $new_file_perm" >&2; exit 1; }

# --start (implies --autostart) with RDP_BROKER_LINK installs, creates 0700/0600 link, enables and restarts systemd unit.
RDP_BROKER_LINK="$LINK_VAL" sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --start >/dev/null
INSTALLED_BIN="$BIN_DIR/rdp-broker"
INSTALLED_LINK="$XDG_CONFIG_HOME/rdp-broker/client.link"
UNIT_FILE="$XDG_CONFIG_HOME/systemd/user/rdp-broker-client.service"
[ -x "$INSTALLED_BIN" ] || { echo "missing $INSTALLED_BIN" >&2; exit 1; }
[ -f "$INSTALLED_LINK" ] || { echo "missing $INSTALLED_LINK" >&2; exit 1; }
[ -f "$UNIT_FILE" ] || { echo "missing $UNIT_FILE" >&2; exit 1; }
conf_perm="$(printf '%.10s' "$(ls -ld "$XDG_CONFIG_HOME/rdp-broker" | awk '{print $1}')")"
link_perm="$(printf '%.10s' "$(ls -ld "$INSTALLED_LINK" | awk '{print $1}')")"
[ "$conf_perm" = "drwx------" ] || { echo "expected 0700 on config dir, got $conf_perm" >&2; exit 1; }
[ "$link_perm" = "-rw-------" ] || { echo "expected 0600 on client.link, got $link_perm" >&2; exit 1; }

status_out="$("$INSTALLED_BIN" -autostart=status)"
case "$status_out" in
  "autostart: enabled"*) ;;
  *) echo "unexpected -autostart=status output: $status_out" >&2; exit 1 ;;
esac
if grep -qE 'smoke-v3-acl-psk|rdpbroker://' "$UNIT_FILE" "$SMOKE_SYSTEMCTL_LOG"; then
  echo "systemd unit or systemctl log leaked PSK/link" >&2
  exit 1
fi
grep -q '^argv:--user restart rdp-broker-client\.service$' "$SMOKE_SYSTEMCTL_LOG"

# Explicit missing --link-file with --autostart must fail closed even when ambient RDP_BROKER_LINK is set.
MISSING_EXPLICIT_LINK="$WORK/does-not-exist.link"
if RDP_BROKER_LINK="$LINK_VAL" sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --autostart --link-file "$MISSING_EXPLICIT_LINK" >/dev/null 2>&1; then
  echo "install-client.sh --autostart with missing explicit --link-file unexpectedly succeeded" >&2
  exit 1
fi
[ ! -e "$MISSING_EXPLICIT_LINK" ] || { echo "install-client.sh unexpectedly created $MISSING_EXPLICIT_LINK" >&2; exit 1; }

# Whitespace/BOM-only RDP_BROKER_LINK with --autostart must fail closed rather than falling back to default client.link.
BOM_WS_LINK="$(printf '\357\273\277   ')"
if RDP_BROKER_LINK="$BOM_WS_LINK" sh "$INSTALL_SH" --binary "$LINUX_BIN" --install-dir "$BIN_DIR" --autostart >/dev/null 2>&1; then
  echo "install-client.sh --autostart with whitespace/BOM-only RDP_BROKER_LINK unexpectedly succeeded" >&2
  exit 1
fi

# --uninstall cleans binary, unit, and config dir.
sh "$INSTALL_SH" --install-dir "$BIN_DIR" --uninstall >/dev/null
[ ! -e "$INSTALLED_BIN" ] || { echo "$INSTALLED_BIN not removed" >&2; exit 1; }
[ ! -e "$UNIT_FILE" ] || { echo "$UNIT_FILE not removed" >&2; exit 1; }
[ ! -e "$XDG_CONFIG_HOME/rdp-broker" ] || { echo "config dir not purged" >&2; exit 1; }

# --uninstall must not execute a decoy rdp-broker-client on PATH when $INSTALLED_BIN is absent.
DECOY_MARKER="$WORK/decoy.marker"
cat > "$SHIM_DIR/rdp-broker-client" <<'EOS'
#!/bin/sh
: > "$SMOKE_DECOY_MARKER"
exit 0
EOS
chmod 0755 "$SHIM_DIR/rdp-broker-client"
cp "$SHIM_DIR/rdp-broker-client" "$SHIM_DIR/rdp-broker"
SMOKE_DECOY_MARKER="$DECOY_MARKER" sh "$INSTALL_SH" --install-dir "$BIN_DIR" --uninstall >/dev/null
[ ! -e "$DECOY_MARKER" ] || { echo "install-client.sh --uninstall executed decoy rdp-broker-client on PATH" >&2; exit 1; }
rm -f "$SHIM_DIR/rdp-broker-client" "$SHIM_DIR/rdp-broker" "$DECOY_MARKER"

# F-03: --uninstall must reject symlinked --install-dir and --purge must reject symlinked config dir.
REAL_SYM_BIN="$WORK/real-bin-target"
mkdir -p "$REAL_SYM_BIN"
ln -s "$REAL_SYM_BIN" "$WORK/sym-install-dir"
if sh "$INSTALL_SH" --install-dir "$WORK/sym-install-dir" --uninstall >/dev/null 2>&1; then
  echo "install-client.sh --uninstall unexpectedly accepted symlinked --install-dir" >&2
  exit 1
fi
REAL_SYM_CFG="$WORK/real-cfg-target"
mkdir -p "$REAL_SYM_CFG"
: > "$REAL_SYM_CFG/keep.txt"
ln -s "$REAL_SYM_CFG" "$XDG_CONFIG_HOME/rdp-broker"
if sh "$INSTALL_SH" --install-dir "$BIN_DIR" --uninstall --purge >/dev/null 2>&1; then
  echo "install-client.sh --uninstall --purge unexpectedly accepted symlinked config dir" >&2
  exit 1
fi
[ -f "$REAL_SYM_CFG/keep.txt" ] || { echo "install-client.sh deleted symlinked config target" >&2; exit 1; }
rm -f "$WORK/sym-install-dir" "$XDG_CONFIG_HOME/rdp-broker"

# F-15 / check install-server.sh syntax & --print-link option surface.
INSTALL_SERVER_SH="$(dirname "$INSTALL_SH")/install-server.sh"
sh -n "$INSTALL_SERVER_SH"
sh "$(dirname "$INSTALL_SERVER_SH")/../../scripts/test_server_credentials.sh" "$INSTALL_SERVER_SH"
sh "$(dirname "$INSTALL_SERVER_SH")/../../scripts/test_release_verification.sh"
sh "$INSTALL_SERVER_SH" --help | grep -q -- '--print-link' || {
  echo "install-server.sh --help missing --print-link flag" >&2
  exit 1
}
'@
            $wslScriptWin = Join-Path $tmp "wsl-smoke.sh"
            [System.IO.File]::WriteAllText($wslScriptWin, ($wslSmokeScript -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
            $wslScriptPath = (& wsl -e wslpath -a ($wslScriptWin -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslScriptPath)) {
                throw "wslpath failed for $wslScriptWin"
            }
            & wsl -e bash $wslScriptPath $wslInstallSh $wslLinuxBin $printedLink
            if ($LASTEXITCODE -ne 0) {
                throw "WSL install-client.sh smoke check failed with exit $LASTEXITCODE"
            }
            $wslSmokeStatus = "PASS"
        }
    }

    Write-Host "[smoke] PASS shared_pin=$sharedPin auto_pin=$autoPin no_psk_exit=$srvNoPskExit/$cliNoPskExit tcp_get=$rSingle replay=SPLICED_TO_DECOY acl_deny_exit=$denyExit doctor_fail_exit=$doctorFailExit link_speedtest=PASS admin_link=200 admin_pprof=$pprofStatus pprof_auth=$pprofUnauthStatus/$pprofAuthStatus/$pprofCmdlineStatus allow_get=$rAllow daemon_get=$rDaemon daemon_stop_again_exit=$stopAgainExit bad_pin_exit=$badExit installer_autostart=PASS installer_sh=$wslSmokeStatus"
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
    $env:APPDATA = $savedAppData
    $env:LOCALAPPDATA = $savedLocalAppData
    $env:PATH = $savedPath
    if ($null -eq $savedSchLog) { Remove-Item Env:SMOKE_SCHTASKS_LOG -ErrorAction SilentlyContinue } else { $env:SMOKE_SCHTASKS_LOG = $savedSchLog }
    if ($null -eq $savedSchState) { Remove-Item Env:SMOKE_SCHTASKS_STATE -ErrorAction SilentlyContinue } else { $env:SMOKE_SCHTASKS_STATE = $savedSchState }
    foreach ($p in $procs) {
        Stop-TrackedProcess $p
    }
    Start-Sleep -Milliseconds 200
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
