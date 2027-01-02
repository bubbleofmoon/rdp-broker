package autostart_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	testTaskSID             = "S-1-5-21-101-202-303-1001"
	testSampleLink          = "rdpbroker://secretpsk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSampleLinkWithLabel = testSampleLink + "#prod"
	testOtherLink           = "rdpbroker://otherpsk@203.0.113.20:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls   []recordedCall
	handler func(name string, args []string) autostart.CommandResult
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) autostart.CommandResult {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, recordedCall{name: name, args: cp})
	if f.handler != nil {
		return f.handler(name, cp)
	}
	return autostart.CommandResult{}
}

func TestParseModeAndConfigValidate(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]autostart.Mode{
		"":         autostart.ModeUnset,
		"   ":      autostart.ModeUnset,
		"on":       autostart.ModeOn,
		" ON ":     autostart.ModeOn,
		"off":      autostart.ModeOff,
		"status":   autostart.ModeStatus,
		"Status\n": autostart.ModeStatus,
	} {
		got, err := autostart.ParseMode(raw)
		if err != nil {
			t.Fatalf("ParseMode(%q) error = %v", raw, err)
		}
		if got != want {
			t.Fatalf("ParseMode(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := autostart.ParseMode("restart"); !errors.Is(err, autostart.ErrInvalidConfig) {
		t.Fatalf("ParseMode(restart) err = %v, want ErrInvalidConfig", err)
	}

	// Valid ModeStatus and ModeOff configs (including Insecure=true for TUI status inspection).
	for _, cfg := range []autostart.Config{
		{Mode: autostart.ModeStatus},
		{Mode: autostart.ModeStatus, Insecure: true},
		{Mode: autostart.ModeStatus, SOCKSAddr: "0.0.0.0:1080"},
		{Mode: autostart.ModeOff},
	} {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%+v) unexpected error: %v", cfg, err)
		}
	}

	// Valid ModeOn configs.
	for _, cfg := range []autostart.Config{
		{Mode: autostart.ModeOn, SOCKSAddr: "127.0.0.1:1080"},
		{Mode: autostart.ModeOn, SOCKSAddr: "[::1]:1080"},
		{Mode: autostart.ModeOn, SOCKSAddr: "localhost:1080"},
		{Mode: autostart.ModeOn, SOCKSAddr: "0.0.0.0:1080", AllowNonLoopbackSOCKS: true, CanonicalLink: testSampleLink, AllowSave: true},
	} {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%+v) unexpected error: %v", cfg, err)
		}
	}

	// Invalid ModeOn / ModeUnset configs.
	invalid := []struct {
		name    string
		cfg     autostart.Config
		wantErr error
	}{
		{
			name:    "unset_mode",
			cfg:     autostart.Config{SOCKSAddr: "127.0.0.1:1080"},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "insecure_on",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "127.0.0.1:1080", Insecure: true},
			wantErr: autostart.ErrInsecureUnsupported,
		},
		{
			name:    "empty_socks",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: ""},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "ephemeral_port_zero",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "127.0.0.1:0"},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "wildcard_port_zero",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: ":0", AllowNonLoopbackSOCKS: true},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "non_loopback_without_opt_in",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "0.0.0.0:1080"},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "bad_socks_syntax",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "bad addr"},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "bad_canonical_link",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "127.0.0.1:1080", CanonicalLink: "not-a-link"},
			wantErr: autostart.ErrInvalidConfig,
		},
		{
			name:    "control_char_link_file",
			cfg:     autostart.Config{Mode: autostart.ModeOn, SOCKSAddr: "127.0.0.1:1080", LinkFilePath: "bad\npath"},
			wantErr: autostart.ErrInvalidConfig,
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate(%+v) err = %v, want %v", tc.cfg, err, tc.wantErr)
			}
		})
	}
}

func TestLinkFileResolutionPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("explicit_link_file_ignores_default_and_never_overwrites", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		home := filepath.Join(tmp, "home")
		cfgDir := filepath.Join(tmp, "cfg")
		mgr := autostart.New(autostart.Options{
			OS:        "linux",
			Runner:    &fakeRunner{},
			ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:   home,
			ConfigDir: cfgDir,
			UID:       "1000",
		})

		explicitPath := filepath.Join(tmp, "custom.link")
		if _, err := mgr.SaveLinkFile(explicitPath, testSampleLink); err != nil {
			t.Fatal(err)
		}

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStatus,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			LinkFilePath:  explicitPath,
			CanonicalLink: testOtherLink,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if st.NeedsSaveLink || st.BlockedReason != "" {
			t.Fatalf("expected ready explicit LinkFilePath, got %+v", st)
		}

		st, err = mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			LinkFilePath:  explicitPath,
			CanonicalLink: testOtherLink,
			AllowSave:     true,
		})
		if err != nil {
			t.Fatalf("Apply(ModeOn): %v", err)
		}
		if st.LinkFile != explicitPath {
			t.Fatalf("st.LinkFile = %q, want %q", st.LinkFile, explicitPath)
		}
		if got := mgr.FindExistingLinkFile(); got != "" {
			t.Fatalf("default client.link should not be created when LinkFilePath is explicit, found %q", got)
		}
	})

	t.Run("matching_existing_link_ignoring_label_reuses_without_save", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		mgr := autostart.New(autostart.Options{
			OS:        "linux",
			Runner:    &fakeRunner{},
			ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:   filepath.Join(tmp, "home"),
			ConfigDir: filepath.Join(tmp, "cfg"),
			UID:       "1000",
		})

		saved, err := mgr.SaveLinkFile("", testSampleLinkWithLabel)
		if err != nil {
			t.Fatal(err)
		}

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStatus,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink, // no label
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if st.NeedsSaveLink || st.BlockedReason != "" {
			t.Fatalf("expected matching link ignoring label not to need save, got %+v", st)
		}

		// AllowSave=false must still succeed when disk link matches CanonicalLink.
		st, err = mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     false,
		})
		if err != nil {
			t.Fatalf("Apply(ModeOn, AllowSave=false) with matching link: %v", err)
		}
		if st.LinkFile != saved {
			t.Fatalf("st.LinkFile = %q, want %q", st.LinkFile, saved)
		}
	})

	t.Run("mismatching_or_missing_canonical_link_respects_allow_save", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		mgr := autostart.New(autostart.Options{
			OS:        "linux",
			Runner:    &fakeRunner{},
			ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:   filepath.Join(tmp, "home"),
			ConfigDir: filepath.Join(tmp, "cfg"),
			UID:       "1000",
		})

		defPath, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.SaveLinkFile("", testOtherLink); err != nil {
			t.Fatal(err)
		}

		// Status reports NeedsSaveLink + SaveLinkPath when disk link differs.
		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStatus,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if !st.NeedsSaveLink || st.SaveLinkPath != defPath || st.BlockedReason != "" {
			t.Fatalf("expected NeedsSaveLink=true, SaveLinkPath=%q, got %+v", defPath, st)
		}

		// ModeOn with AllowSave=false must fail closed without overwriting disk.
		if _, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     false,
		}); !errors.Is(err, autostart.ErrLinkRequired) {
			t.Fatalf("Apply(ModeOn, AllowSave=false) err = %v, want ErrLinkRequired", err)
		}
		rawOnDisk, err := securefile.ReadOwnerOnlyFile(defPath, proto.MaxLinkFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(rawOnDisk)) != testOtherLink {
			t.Fatalf("disk link overwritten despite AllowSave=false: %q", string(rawOnDisk))
		}

		// ModeOn with AllowSave=true saves CanonicalLink and enables.
		st, err = mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		})
		if err != nil {
			t.Fatalf("Apply(ModeOn, AllowSave=true): %v", err)
		}
		if !st.Enabled || st.LinkFile != defPath {
			t.Fatalf("unexpected enabled status: %+v", st)
		}
		rawOnDisk, err = securefile.ReadOwnerOnlyFile(defPath, proto.MaxLinkFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(rawOnDisk)) != testSampleLink {
			t.Fatalf("expected saved link %q, got %q", testSampleLink, string(rawOnDisk))
		}
	})

	t.Run("missing_canonical_and_missing_disk_reports_actionable_hint_and_blocked_reason", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		mgr := autostart.New(autostart.Options{
			OS:        "linux",
			Runner:    &fakeRunner{},
			ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:   filepath.Join(tmp, "home"),
			ConfigDir: filepath.Join(tmp, "cfg"),
			UID:       "1000",
		})
		defPath, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatal(err)
		}

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if st.BlockedReason == "" || !strings.Contains(st.BlockedReason, defPath) {
			t.Fatalf("expected BlockedReason mentioning %q, got %+v", defPath, st)
		}

		_, err = mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeOn,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
			AllowSave: true,
		})
		if !errors.Is(err, autostart.ErrLinkRequired) || !strings.Contains(err.Error(), defPath) {
			t.Fatalf("expected ErrLinkRequired with path hint %q, got %v", defPath, err)
		}
	})

	t.Run("insecure_and_non_loopback_blocked_in_status_and_rejected_in_enable", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}
		mgr := autostart.New(autostart.Options{
			OS:        "linux",
			Runner:    runner,
			ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:   filepath.Join(tmp, "home"),
			ConfigDir: filepath.Join(tmp, "cfg"),
			UID:       "1000",
		})

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
			Insecure:  true,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, Insecure): %v", err)
		}
		if st.BlockedReason == "" {
			t.Fatalf("expected BlockedReason for Insecure=true, got %+v", st)
		}

		if _, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeOn,
			SOCKSAddr: "0.0.0.0:1080",
		}); !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for non-loopback without opt-in, got %v", err)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("expected no runner calls on validation failure, got %#v", runner.calls)
		}
	})

	t.Run("blocked_reason_sanitizes_terminal_controls", func(t *testing.T) {
		t.Parallel()
		tmp := testutil.ExecutableDir(t)
		dirtyCfgDir := filepath.Join(tmp, "cfg-\x1b[31mred")
		mgr := autostart.New(autostart.Options{
			OS: "windows",
			Runner: &fakeRunner{
				handler: func(string, []string) autostart.CommandResult {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				},
			},
			ExecPath: writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
			UserConfigDir: func() (string, error) {
				return dirtyCfgDir, nil
			},
		})

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if strings.Contains(st.BlockedReason, "\x1b") {
			t.Fatalf("BlockedReason leaked raw ESC sequence: %q", st.BlockedReason)
		}

		stSock, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: "bad\x1b[31msocks",
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, dirty socks): %v", err)
		}
		if strings.Contains(stSock.BlockedReason, "\x1b") {
			t.Fatalf("BlockedReason leaked raw ESC sequence from SOCKSAddr: %q", stSock.BlockedReason)
		}

		// Also verify the "Save connection link to <defPath>" hint sanitizes defPath.
		cleanDir := filepath.Join(tmp, "clean")
		calls := 0
		mgrSaveHint := autostart.New(autostart.Options{
			OS: "windows",
			Runner: &fakeRunner{
				handler: func(string, []string) autostart.CommandResult {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				},
			},
			ExecPath: writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
			UserConfigDir: func() (string, error) {
				calls++
				if calls == 1 {
					return cleanDir, nil
				}
				return dirtyCfgDir, nil
			},
		})
		stHint, err := mgrSaveHint.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, save hint): %v", err)
		}
		if !strings.Contains(stHint.BlockedReason, "Save connection link to ") || strings.Contains(stHint.BlockedReason, "\x1b") {
			t.Fatalf("unexpected/unsanitized BlockedReason for save hint: %q", stHint.BlockedReason)
		}
	})
}

func TestSaveAndFindLinkFile(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	mgr := autostart.New(autostart.Options{
		HomeDir:   tmp,
		ConfigDir: filepath.Join(tmp, "cfg"),
	})

	defPath, err := mgr.DefaultLinkFilePath()
	if err != nil {
		t.Fatalf("DefaultLinkFilePath: %v", err)
	}
	if !strings.HasSuffix(defPath, filepath.Join("rdp-broker", "client.link")) {
		t.Fatalf("unexpected DefaultLinkFilePath: %q", defPath)
	}
	if got := mgr.FindExistingLinkFile(); got != "" {
		t.Fatalf("expected empty FindExistingLinkFile before save, got %q", got)
	}

	savedPath, err := mgr.SaveLinkFile("", testSampleLink)
	if err != nil {
		t.Fatalf("SaveLinkFile: %v", err)
	}
	if savedPath != defPath {
		t.Fatalf("SaveLinkFile path = %q, want %q", savedPath, defPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(savedPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("link file perm = %#o, want 0600", info.Mode().Perm())
		}
	}
	if got := mgr.FindExistingLinkFile(); got != savedPath {
		t.Fatalf("FindExistingLinkFile = %q, want %q", got, savedPath)
	}

	if _, err := mgr.SaveLinkFile("", "not-a-link"); !errors.Is(err, autostart.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid link, got %v", err)
	}
}

func TestLinkFileSecurityChecksOnReadAndWrite(t *testing.T) {
	t.Parallel()

	tmp := testutil.ExecutableDir(t)
	runner := &fakeRunner{}
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	mgr := autostart.New(autostart.Options{
		OS:            "linux",
		Runner:        runner,
		ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
		HomeDir:       home,
		ConfigDir:     cfgDir,
		UID:           "1000",
		Getenv:        func(string) string { return "" },
		UserConfigDir: func() (string, error) { return cfgDir, nil },
		GetUID:        func() int { return 1000 },
	})

	defPath, err := mgr.DefaultLinkFilePath()
	if err != nil {
		t.Fatalf("DefaultLinkFilePath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(defPath), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Wrong mode (Unix 0644) / unprotected DACL (Windows os.WriteFile) must be rejected.
	if err := os.WriteFile(defPath, []byte(testSampleLink+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(defPath, 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(defPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 == 0 {
			t.Skipf("umask prevented 0644 (got %#o)", info.Mode().Perm())
		}
	}
	if got := mgr.FindExistingLinkFile(); got != "" {
		t.Fatalf("FindExistingLinkFile accepted insecure file %q", got)
	}
	if _, err := mgr.Enable(context.Background(), autostart.Config{
		LinkFilePath: defPath,
		SOCKSAddr:    autostart.DefaultSOCKSAddr,
	}); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("Enable(insecure link) err = %v, want securefile.ErrInsecurePermissions", err)
	}

	// 2. Oversized link file (> proto.MaxLinkFileBytes) must be rejected even with owner-only perms.
	oversized := testSampleLink + "#" + strings.Repeat("a", proto.MaxLinkFileBytes)
	if err := securefile.WriteOwnerOnlyFile(defPath, []byte(oversized+"\n")); err != nil {
		t.Fatal(err)
	}
	if got := mgr.FindExistingLinkFile(); got != "" {
		t.Fatalf("FindExistingLinkFile accepted oversized file %q", got)
	}
	if _, err := mgr.Enable(context.Background(), autostart.Config{
		LinkFilePath: defPath,
		SOCKSAddr:    autostart.DefaultSOCKSAddr,
	}); !errors.Is(err, securefile.ErrFileTooLarge) {
		t.Fatalf("Enable(oversized link) err = %v, want securefile.ErrFileTooLarge", err)
	}

	// 3. Symlink link file must be rejected on read and write.
	realLink := filepath.Join(tmp, "real.link")
	if err := securefile.WriteOwnerOnlyFile(realLink, []byte(testSampleLink+"\n")); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(tmp, "sym.link")
	if err := os.Symlink(realLink, symLink); err == nil {
		if _, err := mgr.Enable(context.Background(), autostart.Config{
			LinkFilePath: symLink,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
		}); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("Enable(symlink) err = %v, want securefile.ErrSymlink", err)
		}
		if _, err := mgr.SaveLinkFile(symLink, testSampleLink); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("SaveLinkFile(symlink) err = %v, want securefile.ErrSymlink", err)
		}
	}

	// 4. Replace existing regular file atomically via SaveLinkFile -> FindExistingLinkFile succeeds.
	saved, err := mgr.SaveLinkFile("", testSampleLink)
	if err != nil {
		t.Fatalf("SaveLinkFile(replace): %v", err)
	}
	if got := mgr.FindExistingLinkFile(); got != saved {
		t.Fatalf("FindExistingLinkFile = %q, want %q", got, saved)
	}
	if _, err := mgr.Enable(context.Background(), autostart.Config{
		LinkFilePath: saved,
		SOCKSAddr:    autostart.DefaultSOCKSAddr,
	}); err != nil {
		t.Fatalf("Enable(valid saved link): %v", err)
	}
}

func TestAdaptersLifecycle(t *testing.T) {
	t.Parallel()

	type lifecycleCase struct {
		name             string
		goos             string
		exeSuffix        string
		wantBackend      string
		wantConfigSuffix string
		configIsFile     bool
		wantEnableCalls  func(tmpXML string) []recordedCall
		wantStatusCalls  []recordedCall
		wantDisableCalls []recordedCall
		verifyConfig     func(t *testing.T, st autostart.Status, linkPath, exePath, homeDir, capturedXML string)
	}

	cases := []lifecycleCase{
		{
			name:             "linux_systemd_user",
			goos:             "linux",
			wantBackend:      "systemd --user",
			wantConfigSuffix: filepath.Join("systemd", "user", autostart.LinuxUnitName),
			configIsFile:     true,
			wantEnableCalls: func(string) []recordedCall {
				return []recordedCall{
					{name: "systemctl", args: []string{"--user", "daemon-reload"}},
					{name: "systemctl", args: []string{"--user", "enable", autostart.LinuxUnitName}},
				}
			},
			wantStatusCalls: []recordedCall{
				{name: "systemctl", args: []string{"--user", "is-enabled", autostart.LinuxUnitName}},
			},
			wantDisableCalls: []recordedCall{
				{name: "systemctl", args: []string{"--user", "disable", autostart.LinuxUnitName}},
				{name: "systemctl", args: []string{"--user", "daemon-reload"}},
			},
			verifyConfig: func(t *testing.T, st autostart.Status, linkPath, exePath, _, _ string) {
				t.Helper()
				raw, err := securefile.ReadOwnerOnlyFile(st.ConfigPath, 64*1024)
				if err != nil {
					t.Fatalf("ReadOwnerOnlyFile(%q): %v", st.ConfigPath, err)
				}
				text := string(raw)
				wantExe := strings.ReplaceAll(exePath, `\`, `\\`)
				wantLink := strings.ReplaceAll(linkPath, `\`, `\\`)
				if !strings.Contains(text, wantExe) || !strings.Contains(text, wantLink) {
					t.Fatalf("systemd unit missing exe/link:\n%s", text)
				}
				for _, want := range []string{
					`ExecStart="`,
					`"-daemon" "-link-file"`,
					`"-socks" "127.0.0.1:1080"`,
					`ExecStop="`,
					`"-stop"`,
					"Restart=on-failure",
					"WantedBy=default.target",
				} {
					if !strings.Contains(text, want) {
						t.Fatalf("systemd unit missing %q:\n%s", want, text)
					}
				}
				if strings.Contains(text, "secretpsk") || strings.Contains(text, "rdpbroker://") {
					t.Fatalf("systemd unit must not contain PSK or link URI:\n%s", text)
				}
			},
		},
		{
			name:             "darwin_launchd",
			goos:             "darwin",
			wantBackend:      "launchd",
			wantConfigSuffix: filepath.Join("Library", "LaunchAgents", autostart.ServiceLabel+".plist"),
			configIsFile:     true,
			wantEnableCalls: func(string) []recordedCall {
				return []recordedCall{
					{name: "launchctl", args: []string{"enable", "gui/501/" + autostart.ServiceLabel}},
				}
			},
			wantStatusCalls: []recordedCall{
				{name: "launchctl", args: []string{"print-disabled", "gui/501"}},
			},
			wantDisableCalls: []recordedCall{
				{name: "launchctl", args: []string{"disable", "gui/501/" + autostart.ServiceLabel}},
			},
			verifyConfig: func(t *testing.T, st autostart.Status, linkPath, exePath, homeDir, _ string) {
				t.Helper()
				raw, err := securefile.ReadOwnerOnlyFile(st.ConfigPath, 64*1024)
				if err != nil {
					t.Fatalf("ReadOwnerOnlyFile(%q): %v", st.ConfigPath, err)
				}
				text := string(raw)
				wantLogsDir := filepath.Join(homeDir, "Library", "Logs")
				info, err := os.Stat(wantLogsDir)
				if err != nil || !info.IsDir() {
					t.Fatalf("expected launchd logs dir %q to exist: err=%v", wantLogsDir, err)
				}
				for _, want := range []string{
					"<string>" + autostart.ServiceLabel + "</string>",
					"<string>" + exePath + "</string>",
					"<string>-daemon</string>",
					"<string>-link-file</string>",
					"<string>" + linkPath + "</string>",
					"<string>-socks</string>",
					"<string>127.0.0.1:1080</string>",
					"<key>RunAtLoad</key>",
					"<key>SuccessfulExit</key>",
					"<key>Umask</key>",
					"<integer>63</integer>",
					"  <key>Umask</key>\n  <integer>63</integer>",
					"<string>" + filepath.Join(wantLogsDir, "rdp-broker-client.out.log") + "</string>",
					"<string>" + filepath.Join(wantLogsDir, "rdp-broker-client.err.log") + "</string>",
				} {
					if !strings.Contains(text, want) {
						t.Fatalf("launchd plist missing %q:\n%s", want, text)
					}
				}
				if strings.Contains(text, "secretpsk") || strings.Contains(text, "rdpbroker://") {
					t.Fatalf("launchd plist must not contain PSK or link URI:\n%s", text)
				}
			},
		},
		{
			name:             "windows_task_scheduler",
			goos:             "windows",
			exeSuffix:        ".exe",
			wantBackend:      "Task Scheduler",
			wantConfigSuffix: `\` + autostart.WindowsTaskName,
			configIsFile:     false,
			wantEnableCalls: func(tmpXML string) []recordedCall {
				return []recordedCall{
					{name: "schtasks.exe", args: []string{"/Query", "/TN", autostart.WindowsTaskName, "/XML"}},
					{name: "schtasks.exe", args: []string{"/Create", "/TN", autostart.WindowsTaskName, "/XML", tmpXML, "/F"}},
				}
			},
			wantStatusCalls: []recordedCall{
				{name: "schtasks.exe", args: []string{"/Query", "/TN", autostart.WindowsTaskName, "/XML"}},
			},
			wantDisableCalls: []recordedCall{
				{name: "schtasks.exe", args: []string{"/Query", "/TN", autostart.WindowsTaskName, "/XML"}},
				{name: "schtasks.exe", args: []string{"/Query", "/TN", autostart.WindowsTaskName, "/XML"}},
				{name: "schtasks.exe", args: []string{"/Delete", "/TN", autostart.WindowsTaskName, "/F"}},
			},
			verifyConfig: func(t *testing.T, _ autostart.Status, linkPath, exePath, _, capturedXML string) {
				t.Helper()
				if !strings.Contains(capturedXML, "<Command>"+exePath+"</Command>") {
					t.Fatalf("Task XML missing executable path %q:\n%s", exePath, capturedXML)
				}
				if !strings.Contains(capturedXML, "-daemon -link-file "+linkPath+" -socks 127.0.0.1:1080") {
					t.Fatalf("Task XML missing daemon args for %q:\n%s", linkPath, capturedXML)
				}
				for _, want := range []string{"<LogonTrigger>", "<Hidden>false</Hidden>", "<LogonType>InteractiveToken</LogonType>", "<RunLevel>LeastPrivilege</RunLevel>"} {
					if !strings.Contains(capturedXML, want) {
						t.Fatalf("Task XML missing %q:\n%s", want, capturedXML)
					}
				}
				if strings.Count(capturedXML, "<UserId>"+testTaskSID+"</UserId>") != 2 {
					t.Fatal("both the trigger and principal must specify the user's SID")
				}
				if strings.Contains(capturedXML, "secretpsk") || strings.Contains(capturedXML, "rdpbroker://") {
					t.Fatalf("Task XML must not contain PSK or link URI:\n%s", capturedXML)
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmp := testutil.ExecutableDir(t)
			home := filepath.Join(tmp, "home")
			cfgDir := filepath.Join(tmp, "cfg")
			exePath := writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client"+tc.exeSuffix))

			var unitEnabled bool
			var taskCreated bool
			var capturedXML string
			runner := &fakeRunner{
				handler: func(name string, args []string) autostart.CommandResult {
					switch name {
					case "systemctl":
						if len(args) >= 2 {
							switch args[1] {
							case "is-enabled":
								if unitEnabled {
									return autostart.CommandResult{Output: []byte("enabled\n")}
								}
								return autostart.CommandResult{ExitCode: 1, Err: &exec.ExitError{}}
							case "enable":
								unitEnabled = true
								return autostart.CommandResult{}
							case "disable":
								unitEnabled = false
								return autostart.CommandResult{}
							}
						}
					case "schtasks.exe":
						if len(args) > 0 {
							switch args[0] {
							case "/Query":
								if !taskCreated {
									return autostart.CommandResult{ExitCode: 1, Err: errors.New("not found"), Output: []byte("ERROR: The system cannot find the file specified.")}
								}
								return autostart.CommandResult{Output: []byte(capturedXML)}
							case "/Create":
								for i := 0; i+1 < len(args); i++ {
									if args[i] == "/XML" {
										raw, err := os.ReadFile(args[i+1])
										if err != nil {
											return autostart.CommandResult{ExitCode: 1, Err: err}
										}
										capturedXML, err = testutil.TaskXML(raw)
										if err != nil {
											t.Fatal(err)
										}
									}
								}
								taskCreated = true
								return autostart.CommandResult{}
							case "/Delete":
								taskCreated = false
								return autostart.CommandResult{}
							}
						}
					}
					return autostart.CommandResult{}
				},
			}

			uid := "501"
			if tc.goos == "windows" {
				uid = testTaskSID
			}
			mgr := autostart.New(autostart.Options{
				OS:            tc.goos,
				Runner:        runner,
				ExecPath:      exePath,
				HomeDir:       home,
				ConfigDir:     cfgDir,
				UID:           uid,
				Getenv:        func(string) string { return "" },
				UserConfigDir: func() (string, error) { return cfgDir, nil },
				GetUID:        func() int { return 501 },
			})

			ctx := context.Background()
			if _, err := mgr.Enable(ctx, autostart.Config{SOCKSAddr: "127.0.0.1:1080"}); !errors.Is(err, autostart.ErrLinkRequired) {
				t.Fatalf("expected ErrLinkRequired before saving link, got %v", err)
			}
			runner.calls = nil

			linkPath, err := mgr.SaveLinkFile("", testSampleLink)
			if err != nil {
				t.Fatalf("SaveLinkFile: %v", err)
			}

			st, err := mgr.Status(ctx)
			if err != nil {
				t.Fatalf("initial Status: %v", err)
			}
			if !st.Supported || st.Enabled || st.Backend != tc.wantBackend {
				t.Fatalf("unexpected initial status: %+v", st)
			}
			if !strings.HasSuffix(st.ConfigPath, tc.wantConfigSuffix) {
				t.Fatalf("ConfigPath = %q, want suffix %q", st.ConfigPath, tc.wantConfigSuffix)
			}

			// Verify bad SOCKSAddr rejected.
			if _, err := mgr.Enable(ctx, autostart.Config{LinkFilePath: linkPath, SOCKSAddr: "bad addr"}); !errors.Is(err, autostart.ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for bad SOCKSAddr, got %v", err)
			}

			runner.calls = nil
			st, err = mgr.Enable(ctx, autostart.Config{
				LinkFilePath: linkPath,
				SOCKSAddr:    "127.0.0.1:1080",
			})
			if err != nil {
				t.Fatalf("Enable: %v", err)
			}
			if !st.Enabled || st.Backend != tc.wantBackend || st.LinkFile != linkPath {
				t.Fatalf("unexpected enabled status: %+v", st)
			}
			tmpXML := filepath.Join(cfgDir, "rdp-broker", ".rdp-broker-task.xml.tmp")
			if tc.goos == "windows" {
				var actualXML string
				for _, call := range runner.calls {
					if call.name == "schtasks.exe" && len(call.args) > 0 && call.args[0] == "/Create" {
						for i := 0; i+1 < len(call.args); i++ {
							if call.args[i] == "/XML" {
								actualXML = call.args[i+1]
							}
						}
					}
				}
				wantDir := filepath.Join(cfgDir, "rdp-broker")
				gotDir := filepath.Dir(actualXML)
				sameDir := gotDir == wantDir
				if !sameDir {
					if rGot, err1 := filepath.EvalSymlinks(gotDir); err1 == nil {
						if rWant, err2 := filepath.EvalSymlinks(wantDir); err2 == nil && rGot == rWant {
							sameDir = true
						}
					}
				}
				if !sameDir ||
					!strings.HasPrefix(filepath.Base(actualXML), ".rdp-broker-task-") ||
					!strings.HasSuffix(filepath.Base(actualXML), ".xml.tmp") {
					t.Fatalf("unexpected temp XML path %q (want under %q)", actualXML, wantDir)
				}
				tmpXML = actualXML
			}
			if !reflect.DeepEqual(runner.calls, tc.wantEnableCalls(tmpXML)) {
				t.Fatalf("enable calls mismatch:\ngot:  %#v\nwant: %#v", runner.calls, tc.wantEnableCalls(tmpXML))
			}
			if _, err := os.Stat(tmpXML); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected temp XML %q cleaned up, stat err = %v", tmpXML, err)
			}

			runner.calls = nil
			st, err = mgr.Status(ctx)
			if err != nil {
				t.Fatalf("Status after Enable: %v", err)
			}
			if !st.Enabled || st.Backend != tc.wantBackend || st.LinkFile != linkPath {
				t.Fatalf("unexpected enabled status from Status(): %+v", st)
			}
			if !reflect.DeepEqual(runner.calls, tc.wantStatusCalls) {
				t.Fatalf("status calls mismatch:\ngot:  %#v\nwant: %#v", runner.calls, tc.wantStatusCalls)
			}
			// Registration pins the resolved executable. On macOS /var
			// resolves to /private/var, while link and log paths stay literal.
			resolvedExe, err := filepath.EvalSymlinks(exePath)
			if err != nil {
				t.Fatal(err)
			}
			tc.verifyConfig(t, st, linkPath, resolvedExe, home, capturedXML)

			runner.calls = nil
			st, err = mgr.Disable(ctx)
			if err != nil {
				t.Fatalf("Disable: %v", err)
			}
			if st.Enabled {
				t.Fatalf("expected Enabled=false after Disable, got %+v", st)
			}
			if !reflect.DeepEqual(runner.calls, tc.wantDisableCalls) {
				t.Fatalf("disable calls mismatch:\ngot:  %#v\nwant: %#v", runner.calls, tc.wantDisableCalls)
			}
			if tc.configIsFile {
				if _, err := os.Stat(st.ConfigPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected config file removed, stat err = %v", err)
				}
			}

			st, err = mgr.Status(ctx)
			if err != nil {
				t.Fatalf("Status after Disable: %v", err)
			}
			if st.Enabled {
				t.Fatalf("expected Status Enabled=false after Disable, got %+v", st)
			}
		})
	}

	t.Run("escaping_and_non_loopback_flag_through_enable", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()

		// launchd: XML-escapes '&' and emits -socks-allow-non-loopback.
		tmpDarwin := testutil.ExecutableDir(t)
		homeDarwin := filepath.Join(tmpDarwin, "home")
		exeDarwin := filepath.Join(tmpDarwin, "Rdp & Broker", "rdp-broker-client")
		linkDarwin := filepath.Join(tmpDarwin, "My Config & Link", "client.link")
		mgrDarwin := autostart.New(autostart.Options{
			OS:        "darwin",
			Runner:    &fakeRunner{},
			ExecPath:  writeTestExecutable(t, exeDarwin),
			HomeDir:   homeDarwin,
			ConfigDir: filepath.Join(tmpDarwin, "cfg"),
			UID:       "501",
		})
		if _, err := mgrDarwin.SaveLinkFile(linkDarwin, testSampleLink); err != nil {
			t.Fatal(err)
		}
		stDarwin, err := mgrDarwin.Enable(ctx, autostart.Config{
			LinkFilePath:          linkDarwin,
			SOCKSAddr:             "0.0.0.0:1080",
			AllowNonLoopbackSOCKS: true,
		})
		if err != nil {
			t.Fatalf("launchd Enable: %v", err)
		}
		plistBytes, err := securefile.ReadOwnerOnlyFile(stDarwin.ConfigPath, 64*1024)
		if err != nil {
			t.Fatal(err)
		}
		plist := string(plistBytes)
		for _, want := range []string{
			"Rdp &amp; Broker",
			"My Config &amp; Link",
			"<string>0.0.0.0:1080</string>",
			"<string>-socks-allow-non-loopback</string>",
		} {
			if !strings.Contains(plist, want) {
				t.Fatalf("launchd plist missing %q:\n%s", want, plist)
			}
		}

		// systemd: escapes embedded quotes in ExecPath/LinkFilePath and emits -socks-allow-non-loopback.
		if runtime.GOOS != "windows" { // Windows paths forbid '"'
			tmpLinux := testutil.ExecutableDir(t)
			exeLinux := filepath.Join(tmpLinux, `rdp "broker"`, "rdp-broker-client")
			mgrLinux := autostart.New(autostart.Options{
				OS:        "linux",
				Runner:    &fakeRunner{},
				ExecPath:  writeTestExecutable(t, exeLinux),
				HomeDir:   filepath.Join(tmpLinux, "home"),
				ConfigDir: filepath.Join(tmpLinux, "cfg"),
				UID:       "1000",
			})
			linkLinux, err := mgrLinux.SaveLinkFile("", testSampleLink)
			if err != nil {
				t.Fatal(err)
			}
			stLinux, err := mgrLinux.Enable(ctx, autostart.Config{
				LinkFilePath:          linkLinux,
				SOCKSAddr:             "0.0.0.0:1080",
				AllowNonLoopbackSOCKS: true,
			})
			if err != nil {
				t.Fatalf("systemd Enable: %v", err)
			}
			unitBytes, err := securefile.ReadOwnerOnlyFile(stLinux.ConfigPath, 64*1024)
			if err != nil {
				t.Fatal(err)
			}
			unit := string(unitBytes)
			if !strings.Contains(unit, `\"broker\"`) || !strings.Contains(unit, `"-socks-allow-non-loopback"`) {
				t.Fatalf("systemd unit missing quote escape or opt-in flag:\n%s", unit)
			}
		}

		// schtasks: XML-escapes '&', quotes spaces in paths, emits opt-in flag, and rejects '"' in paths.
		tmpWin := testutil.ExecutableDir(t)
		var capturedXML string
		winRunner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Create" {
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "/XML" {
							raw, err := os.ReadFile(args[i+1])
							if err != nil {
								return autostart.CommandResult{ExitCode: 1, Err: err}
							}
							capturedXML, err = testutil.TaskXML(raw)
							if err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				return autostart.CommandResult{}
			},
		}
		exeWin := filepath.Join(tmpWin, "Alice & Bob", "rdp-broker-client.exe")
		linkWin := filepath.Join(tmpWin, "Alice & Bob", "client.link")
		mgrWin := autostart.New(autostart.Options{
			OS:        "windows",
			UID:       testTaskSID,
			Runner:    winRunner,
			ExecPath:  writeTestExecutable(t, exeWin),
			HomeDir:   tmpWin,
			ConfigDir: filepath.Join(tmpWin, "cfg"),
		})
		if _, err := mgrWin.SaveLinkFile(linkWin, testSampleLink); err != nil {
			t.Fatal(err)
		}
		if _, err := mgrWin.Enable(ctx, autostart.Config{
			LinkFilePath:          linkWin,
			SOCKSAddr:             "0.0.0.0:1080",
			AllowNonLoopbackSOCKS: true,
		}); err != nil {
			t.Fatalf("schtasks Enable: %v", err)
		}
		for _, want := range []string{
			"Alice &amp; Bob",
			"&#34;",
			"0.0.0.0:1080 -socks-allow-non-loopback",
		} {
			if !strings.Contains(capturedXML, want) {
				t.Fatalf("Task XML missing %q:\n%s", want, capturedXML)
			}
		}

		badWinMgr := autostart.New(autostart.Options{
			OS:        "windows",
			UID:       testTaskSID,
			Runner:    winRunner,
			ExecPath:  filepath.Join(tmpWin, `bad"exe`),
			HomeDir:   tmpWin,
			ConfigDir: filepath.Join(tmpWin, "cfg"),
		})
		if _, err := badWinMgr.Enable(ctx, autostart.Config{
			LinkFilePath: linkWin,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
		}); !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for quote in Windows exec path, got %v", err)
		}
	})

	t.Run("unsupported_platform", func(t *testing.T) {
		t.Parallel()

		tmp := testutil.ExecutableDir(t)
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}
		mgr := autostart.New(autostart.Options{
			OS:            "plan9",
			Runner:        runner,
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       tmp,
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return tmp, nil },
			GetUID:        func() int { return -1 },
		})

		if _, err := mgr.DefaultLinkFilePath(); !errors.Is(err, autostart.ErrUnsupported) {
			t.Fatalf("expected ErrUnsupported from DefaultLinkFilePath, got %v", err)
		}
		if got := mgr.FindExistingLinkFile(); got != "" {
			t.Fatalf("expected empty FindExistingLinkFile, got %q", got)
		}

		explicitLink := filepath.Join(tmp, "client.link")
		if _, err := mgr.SaveLinkFile(explicitLink, testSampleLink); err != nil {
			t.Fatalf("SaveLinkFile explicit path: %v", err)
		}

		ctx := context.Background()
		st, err := mgr.Status(ctx)
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.Supported || st.Enabled || st.Backend != "" {
			t.Fatalf("expected unsupported Status, got %+v", st)
		}
		if st, err := mgr.Enable(ctx, autostart.Config{
			LinkFilePath: explicitLink,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
		}); !errors.Is(err, autostart.ErrUnsupported) || st.Supported {
			t.Fatalf("expected ErrUnsupported from Enable, got st=%+v err=%v", st, err)
		}
		if st, err := mgr.Disable(ctx); !errors.Is(err, autostart.ErrUnsupported) || st.Supported {
			t.Fatalf("expected ErrUnsupported from Disable, got st=%+v err=%v", st, err)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("expected no runner calls on unsupported platform, got %#v", runner.calls)
		}
	})
}

func TestAdapterHostPathPolicyAndFallbacks(t *testing.T) {
	t.Parallel()

	t.Run("linux_xdg_and_systemctl_missing_wants_fallback", func(t *testing.T) {
		t.Parallel()

		tmp := testutil.ExecutableDir(t)
		home := filepath.Join(tmp, "home")
		xdg := filepath.Join(tmp, "xdg")

		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "systemctl" && len(args) >= 2 && args[1] == "is-enabled" {
					return autostart.CommandResult{ExitCode: -1, Err: exec.ErrNotFound}
				}
				return autostart.CommandResult{}
			},
		}
		mgrXDG := autostart.New(autostart.Options{
			OS:       "linux",
			Runner:   runner,
			ExecPath: writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:  home,
			Getenv: func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return xdg
				}
				return ""
			},
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "unused"), nil },
			GetUID:        func() int { return 1000 },
		})

		linkXDG, err := mgrXDG.DefaultLinkFilePath()
		if err != nil {
			t.Fatalf("DefaultLinkFilePath (XDG): %v", err)
		}
		wantLinkXDG := filepath.Join(xdg, "rdp-broker", "client.link")
		if linkXDG != wantLinkXDG {
			t.Fatalf("XDG link path = %q, want %q", linkXDG, wantLinkXDG)
		}

		st, err := mgrXDG.Status(context.Background())
		if err != nil {
			t.Fatalf("Status (XDG): %v", err)
		}
		wantUnit := filepath.Join(xdg, "systemd", "user", autostart.LinuxUnitName)
		if st.ConfigPath != wantUnit || st.Enabled {
			t.Fatalf("unexpected XDG status before unit/wants: %+v (want ConfigPath=%q)", st, wantUnit)
		}

		if err := os.MkdirAll(filepath.Dir(wantUnit), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wantUnit, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		wantsFile := filepath.Join(xdg, "systemd", "user", "default.target.wants", autostart.LinuxUnitName)
		if err := os.MkdirAll(filepath.Dir(wantsFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wantsFile, []byte("wants"), 0o644); err != nil {
			t.Fatal(err)
		}
		st, err = mgrXDG.Status(context.Background())
		if err != nil {
			t.Fatalf("Status with wants fallback: %v", err)
		}
		if !st.Enabled {
			t.Fatalf("expected Enabled=true via default.target.wants fallback, got %+v", st)
		}

		mgrHome := autostart.New(autostart.Options{
			OS:            "linux",
			Runner:        &fakeRunner{},
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       home,
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "unused"), nil },
			GetUID:        func() int { return 1000 },
		})
		linkHome, err := mgrHome.DefaultLinkFilePath()
		if err != nil {
			t.Fatalf("DefaultLinkFilePath (~/.config): %v", err)
		}
		wantLinkHome := filepath.Join(home, ".config", "rdp-broker", "client.link")
		if linkHome != wantLinkHome {
			t.Fatalf("fallback link path = %q, want %q", linkHome, wantLinkHome)
		}
	})

	t.Run("darwin_alternate_link_path_and_uid_fallback", func(t *testing.T) {
		t.Parallel()

		tmp := testutil.ExecutableDir(t)
		home := filepath.Join(tmp, "home")
		appSupport := filepath.Join(home, "Library", "Application Support")
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}

		mgr := autostart.New(autostart.Options{
			OS:            "darwin",
			Runner:        runner,
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       home,
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return appSupport, nil },
			GetUID:        func() int { return 502 },
		})

		defLink, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatalf("DefaultLinkFilePath: %v", err)
		}
		wantDef := filepath.Join(home, ".config", "rdp-broker", "client.link")
		if defLink != wantDef {
			t.Fatalf("DefaultLinkFilePath = %q, want %q", defLink, wantDef)
		}

		altLink := filepath.Join(appSupport, "rdp-broker", "client.link")
		if _, err := mgr.SaveLinkFile(altLink, testSampleLink); err != nil {
			t.Fatalf("SaveLinkFile(alt): %v", err)
		}
		if got := mgr.FindExistingLinkFile(); got != altLink {
			t.Fatalf("FindExistingLinkFile = %q, want alternate %q", got, altLink)
		}

		mgrExplicit := autostart.New(autostart.Options{
			OS:            "darwin",
			Runner:        &fakeRunner{},
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       home,
			ConfigDir:     filepath.Join(tmp, "explicit-cfg"),
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return appSupport, nil },
			GetUID:        func() int { return 502 },
		})
		if got := mgrExplicit.FindExistingLinkFile(); got != "" {
			t.Fatalf("expected explicit ConfigDir not to fall back to %q, got %q", altLink, got)
		}

		if _, err := mgr.Enable(context.Background(), autostart.Config{
			LinkFilePath: altLink,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
		}); err != nil {
			t.Fatalf("Enable: %v", err)
		}
		wantCalls := []recordedCall{{name: "launchctl", args: []string{"enable", "gui/502/" + autostart.ServiceLabel}}}
		if !reflect.DeepEqual(runner.calls, wantCalls) {
			t.Fatalf("launchctl calls = %#v, want %#v", runner.calls, wantCalls)
		}
	})

	t.Run("windows_user_config_dir_and_disabled_xml", func(t *testing.T) {
		t.Parallel()

		tmp := testutil.ExecutableDir(t)
		appData := filepath.Join(tmp, "AppData", "Roaming")
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{Output: []byte("<Task><Settings><Enabled>false</Enabled></Settings></Task>")}
				}
				return autostart.CommandResult{}
			},
		}

		mgr := autostart.New(autostart.Options{
			OS:            "windows",
			Runner:        runner,
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client.exe")),
			HomeDir:       tmp,
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return appData, nil },
			GetUID:        func() int { return -1 },
		})

		defLink, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatalf("DefaultLinkFilePath: %v", err)
		}
		wantDef := filepath.Join(appData, "rdp-broker", "client.link")
		if defLink != wantDef {
			t.Fatalf("DefaultLinkFilePath = %q, want %q", defLink, wantDef)
		}

		st, err := mgr.Status(context.Background())
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if st.Enabled || !st.Supported {
			t.Fatalf("expected Supported=true, Enabled=false for <Enabled>false</Enabled>, got %+v", st)
		}

		runner.calls = nil
		st, err = mgr.Disable(context.Background())
		if err != nil {
			t.Fatalf("Disable when already disabled: %v", err)
		}
		if st.Enabled {
			t.Fatalf("expected Enabled=false, got %+v", st)
		}
		wantCalls := []recordedCall{{name: "schtasks.exe", args: []string{"/Query", "/TN", autostart.WindowsTaskName, "/XML"}}}
		if !reflect.DeepEqual(runner.calls, wantCalls) {
			t.Fatalf("expected Disable to skip /Delete when disabled, got %#v", runner.calls)
		}
	})
}

func TestDefaultAndExplicitLinkErrorsPreserved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	newTestMgr := func(t *testing.T) (*autostart.Manager, string) {
		t.Helper()
		tmp := testutil.ExecutableDir(t)
		home := filepath.Join(tmp, "home")
		cfgDir := filepath.Join(tmp, "cfg")
		mgr := autostart.New(autostart.Options{
			OS:            "linux",
			Runner:        &fakeRunner{},
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       home,
			ConfigDir:     cfgDir,
			UID:           "1000",
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return cfgDir, nil },
			GetUID:        func() int { return 1000 },
		})
		return mgr, tmp
	}

	writeInsecureLink := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o077 == 0 {
				t.Skipf("umask prevented 0644 (got %#o)", info.Mode().Perm())
			}
		}
	}

	t.Run("default_insecure_link_surfaces_actionable_error_instead_of_ErrLinkRequired", func(t *testing.T) {
		t.Parallel()
		mgr, _ := newTestMgr(t)
		defPath, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatal(err)
		}
		writeInsecureLink(t, defPath, testSampleLink)

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus): %v", err)
		}
		if st.LinkFile != "" || st.BlockedReason == "" || strings.Contains(st.BlockedReason, "Save connection link") {
			t.Fatalf("expected actionable permissions BlockedReason, got %+v", st)
		}

		// Even with an in-memory CanonicalLink, Status must report the security block rather than NeedsSaveLink.
		stWithMem, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStatus,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, CanonicalLink): %v", err)
		}
		if stWithMem.NeedsSaveLink || stWithMem.BlockedReason == "" {
			t.Fatalf("expected BlockedReason and NeedsSaveLink=false for insecure default link, got %+v", stWithMem)
		}

		// Enable / Apply(ModeOn) must return ErrInsecurePermissions, not ErrLinkRequired.
		if _, err := mgr.Enable(ctx, autostart.Config{
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		}); !errors.Is(err, securefile.ErrInsecurePermissions) || errors.Is(err, autostart.ErrLinkRequired) {
			t.Fatalf("Enable(insecure default link) err = %v, want securefile.ErrInsecurePermissions (not ErrLinkRequired)", err)
		}
		if _, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		}); !errors.Is(err, securefile.ErrInsecurePermissions) {
			t.Fatalf("Apply(ModeOn, CanonicalLink) with insecure default link err = %v, want securefile.ErrInsecurePermissions", err)
		}
	})

	t.Run("default_oversized_and_symlink_surface_errors", func(t *testing.T) {
		t.Parallel()
		mgr, tmp := newTestMgr(t)
		defPath, err := mgr.DefaultLinkFilePath()
		if err != nil {
			t.Fatal(err)
		}
		oversized := testSampleLink + "#" + strings.Repeat("a", proto.MaxLinkFileBytes)
		if err := securefile.WriteOwnerOnlyFile(defPath, []byte(oversized+"\n")); err != nil {
			t.Fatal(err)
		}
		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:      autostart.ModeStatus,
			SOCKSAddr: autostart.DefaultSOCKSAddr,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, oversized): %v", err)
		}
		if st.BlockedReason == "" || strings.Contains(st.BlockedReason, "Save connection link") {
			t.Fatalf("expected BlockedReason for oversized default link, got %+v", st)
		}
		if _, err := mgr.Enable(ctx, autostart.Config{SOCKSAddr: autostart.DefaultSOCKSAddr}); !errors.Is(err, securefile.ErrFileTooLarge) {
			t.Fatalf("Enable(oversized default link) err = %v, want securefile.ErrFileTooLarge", err)
		}

		_ = os.Remove(defPath)
		realLink := filepath.Join(tmp, "real.link")
		if err := securefile.WriteOwnerOnlyFile(realLink, []byte(testSampleLink+"\n")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realLink, defPath); err == nil {
			stSym, err := mgr.Apply(ctx, autostart.Config{
				Mode:      autostart.ModeStatus,
				SOCKSAddr: autostart.DefaultSOCKSAddr,
			})
			if err != nil {
				t.Fatalf("Apply(ModeStatus, symlink): %v", err)
			}
			if stSym.BlockedReason == "" || strings.Contains(stSym.BlockedReason, "Save connection link") {
				t.Fatalf("expected BlockedReason for symlink default link, got %+v", stSym)
			}
			if _, err := mgr.Enable(ctx, autostart.Config{SOCKSAddr: autostart.DefaultSOCKSAddr}); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("Enable(symlink default link) err = %v, want securefile.ErrSymlink", err)
			}
		}
	})

	t.Run("explicit_link_file_validated_in_statusForConfig", func(t *testing.T) {
		t.Parallel()
		mgr, tmp := newTestMgr(t)

		missingPath := filepath.Join(tmp, "missing.link")
		stMissing, err := mgr.Apply(ctx, autostart.Config{
			Mode:         autostart.ModeStatus,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: missingPath,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, missing explicit): %v", err)
		}
		if stMissing.LinkFile != "" || stMissing.BlockedReason == "" {
			t.Fatalf("expected empty LinkFile and non-empty BlockedReason for missing explicit link, got %+v", stMissing)
		}

		insecureExplicit := filepath.Join(tmp, "insecure-explicit.link")
		writeInsecureLink(t, insecureExplicit, testSampleLink)
		stInsecure, err := mgr.Apply(ctx, autostart.Config{
			Mode:         autostart.ModeStatus,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: insecureExplicit,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, insecure explicit): %v", err)
		}
		if stInsecure.LinkFile != "" || stInsecure.BlockedReason == "" {
			t.Fatalf("expected empty LinkFile and non-empty BlockedReason for insecure explicit link, got %+v", stInsecure)
		}

		invalidExplicit := filepath.Join(tmp, "invalid-explicit.link")
		if err := securefile.WriteOwnerOnlyFile(invalidExplicit, []byte("rdpbroker://secret-psk@203.0.113.10:3389?pin=nothex\n")); err != nil {
			t.Fatal(err)
		}
		stInvalid, err := mgr.Apply(ctx, autostart.Config{
			Mode:         autostart.ModeStatus,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: invalidExplicit,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, invalid explicit): %v", err)
		}
		if stInvalid.LinkFile != "" || stInvalid.BlockedReason == "" {
			t.Fatalf("expected empty LinkFile and non-empty BlockedReason for invalid explicit link, got %+v", stInvalid)
		}
		if strings.Contains(stInvalid.BlockedReason, "secret-psk") {
			t.Fatalf("explicit invalid link BlockedReason leaked PSK: %q", stInvalid.BlockedReason)
		}

		validExplicit := filepath.Join(tmp, "valid-explicit.link")
		if _, err := mgr.SaveLinkFile(validExplicit, testSampleLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(validExplicit, filepath.Join(tmp, "sym-explicit.link")); err == nil {
			stSym, err := mgr.Apply(ctx, autostart.Config{
				Mode:         autostart.ModeStatus,
				SOCKSAddr:    autostart.DefaultSOCKSAddr,
				LinkFilePath: filepath.Join(tmp, "sym-explicit.link"),
			})
			if err != nil {
				t.Fatalf("Apply(ModeStatus, symlink explicit): %v", err)
			}
			if stSym.LinkFile != "" || stSym.BlockedReason == "" {
				t.Fatalf("expected empty LinkFile and BlockedReason for symlink explicit link, got %+v", stSym)
			}
		}

		stValid, err := mgr.Apply(ctx, autostart.Config{
			Mode:         autostart.ModeStatus,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: validExplicit,
		})
		if err != nil {
			t.Fatalf("Apply(ModeStatus, valid explicit): %v", err)
		}
		if stValid.LinkFile != validExplicit || stValid.BlockedReason != "" {
			t.Fatalf("expected LinkFile=%q and empty BlockedReason, got %+v", validExplicit, stValid)
		}
	})
}

func TestMalformedLinkErrorsRedactPSK(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := testutil.ExecutableDir(t)
	mgr := autostart.New(autostart.Options{
		OS:        "linux",
		Runner:    &fakeRunner{},
		ExecPath:  writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
		HomeDir:   filepath.Join(tmp, "home"),
		ConfigDir: filepath.Join(tmp, "cfg"),
		UID:       "1000",
	})

	malformedLinks := []string{
		"rdpbroker://secret-psk@bad host:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"rdpbroker://secret-psk@203.0.113.10:3389?pin=bad",
		"rdpbroker://secret-psk@203.0.113.10",
		"rdpbroker://secret-psk@\x00bad",
		"rdpbroker://secret-psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&bad=1",
		strings.Repeat("\u0130", 16) + "RDPBROKER://secret-psk@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}

	for i, badLink := range malformedLinks {
		err := (autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: badLink,
		}).Validate()
		if !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("case %d Config.Validate err = %v, want ErrInvalidConfig", i, err)
		}
		if strings.Contains(err.Error(), "secret-psk") {
			t.Fatalf("case %d Config.Validate leaked PSK: %v", i, err)
		}

		if _, err := mgr.SaveLinkFile("", badLink); !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("case %d SaveLinkFile err = %v, want ErrInvalidConfig", i, err)
		} else if strings.Contains(err.Error(), "secret-psk") {
			t.Fatalf("case %d SaveLinkFile leaked PSK: %v", i, err)
		}

		badFile := filepath.Join(tmp, "bad-"+string(rune('a'+i))+".link")
		if werr := securefile.WriteOwnerOnlyFile(badFile, []byte(badLink+"\n")); werr != nil {
			t.Fatal(werr)
		}
		if _, err := mgr.Enable(ctx, autostart.Config{
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: badFile,
		}); !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("case %d Enable(badFile) err = %v, want ErrInvalidConfig", i, err)
		} else if strings.Contains(err.Error(), "secret-psk") {
			t.Fatalf("case %d Enable(badFile) leaked PSK: %v", i, err)
		}
	}

	oversizedLink := testSampleLink + "#" + strings.Repeat("x", proto.MaxLinkFileBytes+128)
	if _, err := mgr.SaveLinkFile(filepath.Join(tmp, "too-big.link"), oversizedLink); !errors.Is(err, autostart.ErrInvalidConfig) {
		t.Fatalf("SaveLinkFile(oversized) err = %v, want ErrInvalidConfig", err)
	}
}

func TestSystemdStatusPropagatesCanceledContext(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	exePath := filepath.Join(tmp, "rdp-broker-client")
	if err := os.WriteFile(exePath, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(cfgDir, "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, autostart.LinuxUnitName), []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := autostart.New(autostart.Options{
		OS:            "linux",
		Runner:        &fakeRunner{},
		ExecPath:      exePath,
		HomeDir:       filepath.Join(tmp, "home"),
		ConfigDir:     cfgDir,
		Getenv:        func(string) string { return "" },
		UserConfigDir: func() (string, error) { return cfgDir, nil },
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := mgr.Status(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Status(canceledCtx) = %v, want context.Canceled", err)
	}
}

func TestModeSaveLinkAndModeStartAcrossBackends(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("save_link_writes_file_without_touching_service", func(t *testing.T) {
		tmp := testutil.ExecutableDir(t)
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}
		mgr := autostart.New(autostart.Options{
			OS:            "linux",
			Runner:        runner,
			ExecPath:      writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
			HomeDir:       filepath.Join(tmp, "home"),
			ConfigDir:     filepath.Join(tmp, "cfg"),
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
		})

		customFile := filepath.Join(tmp, "nested", "custom.link")
		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeSaveLink,
			CanonicalLink: "\xef\xbb\xbf" + testSampleLink + "\n",
			LinkFilePath:  customFile,
		})
		if err != nil {
			t.Fatalf("ModeSaveLink Apply: %v", err)
		}
		if st.LinkFile != customFile || st.SaveLinkPath != customFile || !st.Supported {
			t.Fatalf("unexpected ModeSaveLink Status: %+v", st)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("ModeSaveLink unexpectedly invoked OS runner: %+v", runner.calls)
		}
		raw, err := os.ReadFile(customFile)
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", customFile, err)
		}
		if string(raw) != testSampleLink+"\n" {
			t.Fatalf("saved link bytes = %q, want %q", string(raw), testSampleLink+"\n")
		}

		if err := (autostart.Config{Mode: autostart.ModeSaveLink}).Validate(); !errors.Is(err, autostart.ErrLinkRequired) {
			t.Fatalf("Validate(ModeSaveLink without link) = %v, want ErrLinkRequired", err)
		}
		if err := (autostart.Config{Mode: autostart.ModeSaveLink, Insecure: true, CanonicalLink: testSampleLink}).Validate(); !errors.Is(err, autostart.ErrInsecureUnsupported) {
			t.Fatalf("Validate(ModeSaveLink with Insecure) = %v, want ErrInsecureUnsupported", err)
		}
		if _, err := mgr.Apply(ctx, autostart.Config{Mode: autostart.ModeSaveLink}); !errors.Is(err, autostart.ErrLinkRequired) {
			t.Fatalf("ModeSaveLink without link err = %v, want ErrLinkRequired", err)
		}
		if _, err := mgr.Apply(ctx, autostart.Config{Mode: autostart.ModeSaveLink, Insecure: true, CanonicalLink: testSampleLink}); !errors.Is(err, autostart.ErrInsecureUnsupported) {
			t.Fatalf("ModeSaveLink with Insecure err = %v, want ErrInsecureUnsupported", err)
		}
	})

	t.Run("start_systemd_restart", func(t *testing.T) {
		tmp := testutil.ExecutableDir(t)
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}
		exe := filepath.Join(tmp, "rdp-broker-client")
		if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		mgr := autostart.New(autostart.Options{
			OS:            "linux",
			Runner:        runner,
			ExecPath:      exe,
			HomeDir:       filepath.Join(tmp, "home"),
			ConfigDir:     filepath.Join(tmp, "cfg"),
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
		})

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStart,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		})
		if err != nil {
			t.Fatalf("ModeStart(linux): %v", err)
		}
		if !st.Enabled || st.LinkFile == "" {
			t.Fatalf("unexpected ModeStart(linux) Status: %+v", st)
		}
		var sawRestart bool
		for _, call := range runner.calls {
			if call.name == "systemctl" && len(call.args) == 3 && call.args[0] == "--user" && call.args[1] == "restart" && call.args[2] == autostart.LinuxUnitName {
				sawRestart = true
			}
		}
		if !sawRestart {
			t.Fatalf("expected systemctl --user restart call, got: %+v", runner.calls)
		}

		// Missing explicit LinkFilePath must fail closed even when default client.link exists.
		if _, err := mgr.Apply(ctx, autostart.Config{
			Mode:         autostart.ModeStart,
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: filepath.Join(tmp, "missing.link"),
		}); !errors.Is(err, autostart.ErrLinkRequired) {
			t.Fatalf("ModeStart(missing explicit LinkFilePath) err = %v, want ErrLinkRequired", err)
		}
	})

	t.Run("start_launchd_bootout_bootstrap", func(t *testing.T) {
		tmp := testutil.ExecutableDir(t)
		exe := filepath.Join(tmp, "rdp-broker-client")
		if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(exe)
		if err != nil {
			t.Fatal(err)
		}
		plist := filepath.Join(tmp, "home", "Library", "LaunchAgents", autostart.ServiceLabel+".plist")
		runner := &fakeRunner{handler: func(_ string, args []string) autostart.CommandResult {
			if args[0] == "print" {
				return autostart.CommandResult{Output: []byte("path = " + plist + "\nprogram = " + resolved + "\n")}
			}
			return autostart.CommandResult{}
		}}
		mgr := autostart.New(autostart.Options{
			OS:            "darwin",
			Runner:        runner,
			ExecPath:      exe,
			HomeDir:       filepath.Join(tmp, "home"),
			ConfigDir:     filepath.Join(tmp, "cfg"),
			UID:           "501",
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
		})

		st, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStart,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		})
		if err != nil {
			t.Fatalf("ModeStart(darwin): %v", err)
		}
		if len(runner.calls) < 3 {
			t.Fatalf("expected launchctl enable + bootout + bootstrap calls, got %+v", runner.calls)
		}
		last := runner.calls[len(runner.calls)-1]
		if last.name != "launchctl" || len(last.args) != 3 || last.args[0] != "bootstrap" || last.args[1] != "gui/501" || last.args[2] != st.ConfigPath {
			t.Fatalf("unexpected final launchctl call: %+v", last)
		}
	})

	t.Run("start_windows_schtasks_run", func(t *testing.T) {
		tmp := testutil.ExecutableDir(t)
		runner := &fakeRunner{
			handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			},
		}
		exe := filepath.Join(tmp, "rdp-broker-client.exe")
		if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		mgr := autostart.New(autostart.Options{
			OS:            "windows",
			UID:           testTaskSID,
			Runner:        runner,
			ExecPath:      exe,
			HomeDir:       filepath.Join(tmp, "home"),
			ConfigDir:     filepath.Join(tmp, "cfg"),
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
		})

		if _, err := mgr.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeStart,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		}); err != nil {
			t.Fatalf("ModeStart(windows): %v", err)
		}
		last := runner.calls[len(runner.calls)-1]
		if last.name != "schtasks.exe" || len(last.args) != 3 || last.args[0] != "/Run" || last.args[1] != "/TN" || last.args[2] != autostart.WindowsTaskName {
			t.Fatalf("unexpected final schtasks call: %+v", last)
		}
	})
}

func TestAutostartHardeningXDGAndSymlinksAndControls(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Relative XDG_CONFIG_HOME is ignored (falls back to home/.config).
	tmp := testutil.ExecutableDir(t)
	home := filepath.Join(tmp, "home")
	mgrRel := autostart.New(autostart.Options{
		OS:       "linux",
		Runner:   &fakeRunner{},
		ExecPath: writeTestExecutable(t, filepath.Join(tmp, "rdp-broker-client")),
		HomeDir:  home,
		Getenv: func(k string) string {
			if k == "XDG_CONFIG_HOME" {
				return "relative/cfg"
			}
			return ""
		},
		UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
	})
	stRel, err := mgrRel.Status(ctx)
	if err != nil {
		t.Fatalf("Status(relative XDG_CONFIG_HOME): %v", err)
	}
	if strings.Contains(stRel.ConfigPath, "relative") || !strings.HasPrefix(stRel.ConfigPath, filepath.Join(home, ".config")) {
		t.Fatalf("ConfigPath used relative XDG_CONFIG_HOME: %q", stRel.ConfigPath)
	}

	// 2. Symlinked unit file (linux) / plist (darwin) fails closed in Status().
	for _, tc := range []struct {
		osName  string
		relPath string
	}{
		{osName: "linux", relPath: filepath.Join("systemd", "user", autostart.LinuxUnitName)},
		{osName: "darwin", relPath: filepath.Join("LaunchAgents", autostart.ServiceLabel+".plist")},
	} {
		t.Run("symlink_status_"+tc.osName, func(t *testing.T) {
			root := t.TempDir()
			cfgBase := filepath.Join(root, "cfg")
			if tc.osName == "darwin" {
				cfgBase = filepath.Join(root, "home")
			}
			var targetFile string
			if tc.osName == "linux" {
				targetFile = filepath.Join(cfgBase, tc.relPath)
			} else {
				targetFile = filepath.Join(root, "home", "Library", tc.relPath)
			}
			if err := os.MkdirAll(filepath.Dir(targetFile), 0o700); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(root, "victim.txt")
			if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, targetFile); err != nil {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			mgrSym := autostart.New(autostart.Options{
				OS:            tc.osName,
				Runner:        &fakeRunner{},
				ExecPath:      filepath.Join(root, "rdp-broker-client"),
				HomeDir:       filepath.Join(root, "home"),
				ConfigDir:     filepath.Join(root, "cfg"),
				UID:           "501",
				Getenv:        func(string) string { return "" },
				UserConfigDir: func() (string, error) { return filepath.Join(root, "cfg"), nil },
			})
			if _, err := mgrSym.Status(ctx); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("Status(%s symlink) err = %v, want ErrSymlink", tc.osName, err)
			}
		})
	}

	// 3. Control characters (< 0x20 and 0x7f) rejected in ExecPath / LinkFilePath.
	for _, bad := range []string{"bad\tbin", "bad\x1bbin", "bad\x7fbin"} {
		mgrBad := autostart.New(autostart.Options{
			OS:            "linux",
			Runner:        &fakeRunner{},
			ExecPath:      filepath.Join(tmp, bad),
			HomeDir:       home,
			ConfigDir:     filepath.Join(tmp, "cfg"),
			Getenv:        func(string) string { return "" },
			UserConfigDir: func() (string, error) { return filepath.Join(tmp, "cfg"), nil },
		})
		if _, err := mgrBad.Apply(ctx, autostart.Config{
			Mode:          autostart.ModeOn,
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		}); !errors.Is(err, autostart.ErrInvalidConfig) {
			t.Fatalf("Apply(ExecPath=%q) err = %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func writeTestExecutable(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEnableRejectsReplaceableExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	for _, tc := range []struct {
		name      string
		unsafeDir bool
	}{
		{"writable file", false},
		{"writable parent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			exe := writeTestExecutable(t, filepath.Join(root, "bin", "client"))
			if tc.unsafeDir {
				if err := os.Chmod(filepath.Dir(exe), 0o777); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(exe, 0o766); err != nil {
				t.Fatal(err)
			}
			runner := &fakeRunner{
				handler: func(name string, args []string) autostart.CommandResult {
					if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
						return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
					}
					return autostart.CommandResult{}
				},
			}
			m := autostart.New(autostart.Options{OS: "linux", Runner: runner, ExecPath: exe, ConfigDir: root})
			_, err := m.Enable(context.Background(), autostart.Config{SOCKSAddr: autostart.DefaultSOCKSAddr, CanonicalLink: testSampleLink, AllowSave: true})
			if !errors.Is(err, autostart.ErrInvalidConfig) || len(runner.calls) != 0 {
				t.Fatalf("Enable = %v, service calls = %v", err, runner.calls)
			}
		})
	}
}
