package winservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
)

func TestProtectedRecords(t *testing.T) {
	in := []byte("fixture connection secret")
	protected, err := protect(in, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(protected, in) {
		t.Fatal("record contains plaintext")
	}
	out, err := protect(protected, false)
	if err != nil || !bytes.Equal(in, out) {
		t.Fatal("protected record did not round trip")
	}
	for _, value := range [][]byte{nil, make([]byte, 65537)} {
		if _, err := protect(value, true); err == nil {
			t.Fatal("expected a size error")
		}
	}
}

func TestServiceRequiresPinnedLinkAndLoopback(t *testing.T) {
	link := "rdpbroker://fixture@127.0.0.1:1?pin=" + strings.Repeat("a", 64)
	for _, c := range []configuration{
		{Link: "rdpbroker://fixture@127.0.0.1:1", Listen: "127.0.0.1:1080"},
		{Link: link, Listen: "192.0.2.2:1080"},
		{Link: link, Listen: "127.0.0.1:0", PoolSize: 17},
		{Link: link, Listen: "127.0.0.1:0", StreamIdle: "-1s"},
	} {
		if _, err := c.clientConfig(); err == nil {
			t.Fatal("accepted invalid service configuration")
		}
	}
}

// Invoked only by the isolated Windows service test runner, on a fresh
// hosted Windows image. A normal go test never opens or modifies a service.
func TestInstalledServiceLifecycle(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SERVICE") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires the disposable Windows service fixture")
	}
	if !Installed() {
		t.Fatal("service did not recognize the installing SID")
	}
	const secret = "windows-service-test-key"
	link := "rdpbroker://" + secret + "@127.0.0.1:1?pin=" + strings.Repeat("a", 64)
	if err := Configure(link, "127.0.0.1:0", 16, "2h"); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, configKey, registry.READ)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	raw, _, err := key.GetBinaryValue("Data")
	if err != nil || bytes.Contains(raw, []byte(secret)) {
		t.Fatal("invalid protected configuration record")
	}
	state, err := LiveState()
	if err != nil {
		t.Fatal(err)
	}
	c, err := adminapi.NewClient(adminapi.ClientConfig{LoadState: LiveState, AllowStateReload: true, RequireHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var result json.RawMessage
		if _, err := adminapi.SyncStatusAndLogs(ctx, c, adminapi.SyncOptions[json.RawMessage]{FailOnReloadErr: true}); err != nil {
			t.Fatal(err)
		}
		if err := c.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &result); err != nil || bytes.Contains(result, []byte(secret)) {
			t.Fatalf("admin status: %v", err)
		}
		var settings struct {
			Limit int    `json:"pool_size"`
			Idle  string `json:"stream_idle"`
		}
		if json.Unmarshal(result, &settings) != nil || settings.Limit != 16 || settings.Idle != "2h" {
			t.Fatal("Windows service lost the selected network settings")
		}
	}
	checkHistory := func(action string) history.Report {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var result history.Report
		if err := c.DoJSON(ctx, http.MethodPost, "/api/v1/diagnostic-history", map[string]string{"action": action}, &result); err != nil {
			t.Fatal(err)
		}
		if !result.Service {
			t.Fatal("wrong storage scope")
		}
		return result
	}
	check()
	if checkHistory("show").Enabled || !checkHistory("enable").Enabled {
		t.Fatal("history state did not change")
	}
	stored, err := registry.OpenKey(registry.LOCAL_MACHINE, stateKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := stored.GetBinaryValue("History")
	stored.Close()
	if err != nil || len(data) == 0 || bytes.Contains(data, []byte("windows-service")) || bytes.Contains(data, []byte(secret)) {
		t.Fatal("expected a protected history record")
	}
	conn, err := net.DialTimeout("tcp", state.SOCKSAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := LiveState(); !errors.Is(err, adminapi.ErrNoRuntimeState) {
		t.Fatalf("a stopped service must yield endpoint discovery to the user client: %v", err)
	}
	next, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	if next.Token == state.Token || next.ClientIdentity == state.ClientIdentity {
		t.Fatal("service reused its local management credentials")
	}
	check()
	rep := checkHistory("show")
	if !rep.Enabled || len(rep.Events) < 2 {
		t.Fatal("service history lost across restart")
	}
	if checkHistory("disable").Enabled || len(checkHistory("show").Events) != 0 {
		t.Fatal("service history was not cleared")
	}
}
