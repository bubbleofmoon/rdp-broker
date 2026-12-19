//go:build windows

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func TestWindowsUpdaterRejectsWritableTempExecutableAndPreservesSharedReadDACL(t *testing.T) {
	testutil.InstallTestCLI(t)

	// 1. Executable with inherited extra-SID write ACE in %TEMP% must fail ValidateSafeTargetFile.
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	ownerSID := tu.User.Sid
	extraSID, err := windows.StringToSid("S-1-5-21-999999999-888888888-777777777-2345")
	if err != nil {
		t.Fatal(err)
	}
	tempDir := t.TempDir()
	tempDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(extraSID),
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(tempDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, tempDACL, nil); err != nil {
		t.Fatal(err)
	}
	writableExe := filepath.Join(tempDir, "rdp-broker-client.exe")
	if err := os.WriteFile(writableExe, []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateInstalledTarget(writableExe); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("validateInstalledTarget(writable in %%TEMP%%) = %v, want ErrInsecurePermissions", err)
	}

	// 2. Shared install target granting BUILTIN\Users:(RX) must preserve that RX ACE across swap.
	sharedDir := t.TempDir()
	// Make sharedDir safe owner-only for directory writes while target file has BUILTIN\Users:(RX).
	dirDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(sharedDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dirDACL, nil); err != nil {
		t.Fatal(err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	oldBytes := compileTestVersionBinary(t, filepath.Join(binDir, "old.exe"), "rdp-broker-client v1.0.0 (commit old, built 2026-12-01)", 0)
	newBytes := compileTestVersionBinary(t, filepath.Join(binDir, "new.exe"), "rdp-broker-client v2.0.0 (commit new, built 2026-12-02)", 0)

	targetPath := filepath.Join(sharedDir, "rdp-broker-client.exe")
	writeTestTargetBinary(t, targetPath, oldBytes)
	if out, err := exec.Command("icacls", targetPath, "/grant", "*S-1-5-32-545:(RX)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant Users:(RX): %v (%s)", err, string(out))
	}

	assetName := "rdp-broker-client-windows-amd64.exe"
	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sha256Hex(newBytes), assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBytes)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	u := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		TargetPath:     targetPath,
		CachePath:      filepath.Join(t.TempDir(), "cache.json"),
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})
	res, err := u.Update(context.Background(), "", "v2.0.0")
	if err != nil || !res.Updated {
		t.Fatalf("Update shared target = (%+v, %v), want Updated=true", res, err)
	}

	sd, err := windows.GetNamedSecurityInfo(targetPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL = (%v, %v)", dacl, err)
	}
	foundUsersRX := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(usersSID) {
			foundUsersRX = true
		}
	}
	if !foundUsersRX {
		t.Fatalf("expected updated shared executable %q to preserve BUILTIN\\Users:(RX) ACE", targetPath)
	}
}
