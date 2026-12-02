package version

import "testing"

func TestVersionDefaultsAndFormat(t *testing.T) {
	if Version != "dev" {
		t.Fatalf("default Version = %q, want %q", Version, "dev")
	}
	if Commit != "unknown" {
		t.Fatalf("default Commit = %q, want %q", Commit, "unknown")
	}
	if BuildDate != "unknown" {
		t.Fatalf("default BuildDate = %q, want %q", BuildDate, "unknown")
	}

	if got, want := Format("rdp-broker-client"), "rdp-broker-client dev (commit unknown, built unknown)"; got != want {
		t.Fatalf("Format(client) = %q, want %q", got, want)
	}
	if got, want := Format(""), "dev (commit unknown, built unknown)"; got != want {
		t.Fatalf("Format(\"\") = %q, want %q", got, want)
	}
	for _, dev := range []string{"", " ", "dev", "DEV", " Dev "} {
		if !IsDev(dev) {
			t.Fatalf("IsDev(%q) = false, want true", dev)
		}
	}
	for _, rel := range []string{"v1.0.0", "1.0.0", "v0.1.0-rc1"} {
		if IsDev(rel) {
			t.Fatalf("IsDev(%q) = true, want false", rel)
		}
	}
}

func TestVersionInjectedMetadataFormat(t *testing.T) {
	origVersion, origCommit, origBuildDate := Version, Commit, BuildDate
	t.Cleanup(func() {
		Version = origVersion
		Commit = origCommit
		BuildDate = origBuildDate
	})

	Version = "v1.2.3"
	Commit = "0123456789ab"
	BuildDate = "2026-12-01T20:00:00Z"

	if got, want := Format("rdp-broker-server"), "rdp-broker-server v1.2.3 (commit 0123456789ab, built 2026-12-01T20:00:00Z)"; got != want {
		t.Fatalf("Format(server) = %q, want %q", got, want)
	}
}

func TestVersionParseStrictCanonical(t *testing.T) {
	valid := []struct {
		output         string
		expectedBinary string
		wantVer        string
		wantCommit     string
		wantDate       string
	}{
		{
			output:         "rdp-broker-client dev (commit unknown, built unknown)",
			expectedBinary: "rdp-broker-client",
			wantVer:        "dev",
			wantCommit:     "unknown",
			wantDate:       "unknown",
		},
		{
			output:         "rdp-broker-server v1.2.3 (commit 0123456789ab, built 2026-12-01T20:00:00Z)\n",
			expectedBinary: "rdp-broker-server",
			wantVer:        "v1.2.3",
			wantCommit:     "0123456789ab",
			wantDate:       "2026-12-01T20:00:00Z",
		},
		{
			output:         "rdp-broker-server v1.2.3 (commit 0123456789ab, built 2026-12-01T20:00:00Z)\r\n",
			expectedBinary: "rdp-broker-server",
			wantVer:        "v1.2.3",
			wantCommit:     "0123456789ab",
			wantDate:       "2026-12-01T20:00:00Z",
		},
		{
			output:         "v1.2.3-rc.1+build.4 (commit abcdef0-dirty, built 2026-12-01T20:00:00+08:00)",
			expectedBinary: "",
			wantVer:        "v1.2.3-rc.1+build.4",
			wantCommit:     "abcdef0-dirty",
			wantDate:       "2026-12-01T20:00:00+08:00",
		},
	}
	for _, tc := range valid {
		ver, commit, built, ok := Parse(tc.output, tc.expectedBinary)
		if !ok || ver != tc.wantVer || commit != tc.wantCommit || built != tc.wantDate {
			t.Fatalf("Parse(%q, %q) = (%q, %q, %q, %v), want (%q, %q, %q, true)",
				tc.output, tc.expectedBinary, ver, commit, built, ok, tc.wantVer, tc.wantCommit, tc.wantDate)
		}
	}

	invalid := []struct {
		output         string
		expectedBinary string
	}{
		{"", "rdp-broker-client"},
		{"other-bin v1.0.0 (commit abc, built 2026-12-01)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01)\nextra", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0\x00 (commit abc, built 2026-12-01)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc\x1b[31m, built 2026-12-01)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01\x07)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit  abc, built 2026-12-01)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01 )", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc;evil, built 2026-12-01)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01, extra)", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026\u201412\u201401)", "rdp-broker-client"},
		{"\trdp-broker-client v1.0.0 (commit abc, built 2026-12-01)", "rdp-broker-client"},
		{" rdp-broker-client v1.0.0 (commit abc, built 2026-12-01)\n", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01) \n", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01)\n\n", "rdp-broker-client"},
		{"rdp-broker-client v1.0.0 (commit abc, built 2026-12-01)\r", "rdp-broker-client"},
		{"\tv1.0.0 (commit abc, built 2026-12-01)", ""},
		{" v1.0.0 (commit abc, built 2026-12-01)\n", ""},
		{"v1.0.0 (commit abc, built 2026-12-01)\n\n", ""},
	}
	for _, tc := range invalid {
		if ver, commit, built, ok := Parse(tc.output, tc.expectedBinary); ok {
			t.Fatalf("Parse(%q, %q) unexpectedly succeeded: (%q, %q, %q)", tc.output, tc.expectedBinary, ver, commit, built)
		}
	}
}
