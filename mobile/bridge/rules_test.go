package bridge_test

import (
	"encoding/json"
	"github.com/bubbleofmoon/rdp-broker/mobile/bridge"
	"strings"
	"testing"
)

type view struct {
	Revision string   `json:"revision"`
	Rules    bool     `json:"rules"`
	Routes   []string `json:"routes"`
	Ready    bool     `json:"ready"`
	Next     int64    `json:"next"`
	Hours    int      `json:"hours"`
	Last     int64    `json:"last"`
	Token    string   `json:"token"`
}

func read(t *testing.T, raw string, err error) view {
	t.Helper()
	var v view
	if err != nil || json.Unmarshal([]byte(raw), &v) != nil {
		t.Fatalf("bad status: %v", err)
	}
	return v
}
func TestRuleCommitPreservesWorkingSettings(t *testing.T) {
	dir := t.TempDir()
	a, b := bridge.OpenRules(dir), bridge.OpenRules(dir)
	raw, e := a.Snapshot()
	s := read(t, raw, e)
	if s.Rules || s.Hours != 24 || len(s.Routes) != 2 {
		t.Fatal("first launch should use global routing")
	}
	raw, e = a.Preview("IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY", "", 12)
	one := read(t, raw, e)
	if !one.Ready || one.Token == "" {
		t.Fatal("expected consent token")
	}
	raw, e = b.Preview("IP-CIDR,192.168.0.0/16,DIRECT", "", 24)
	two := read(t, raw, e)
	if a.Apply(two.Token) == nil {
		t.Fatal("foreign preview accepted")
	}
	if e = a.Apply(one.Token); e != nil {
		t.Fatal(e)
	}
	if b.Apply(two.Token) == nil || a.Apply(one.Token) == nil {
		t.Fatal("stale preview replaced a live profile")
	}
	raw, e = b.Snapshot()
	current := read(t, raw, e)
	if !current.Rules || current.Hours != 12 || current.Revision == "" || current.Next != 0 || len(current.Routes) < 3 {
		t.Fatal(current)
	}
	raw, e = a.Preview("||example.org^\n@@||except.example.org^\n/unsupported/", "", 24)
	bad := read(t, raw, e)
	if bad.Ready || a.Apply(bad.Token) == nil {
		t.Fatal("unsupported policy activated")
	}
	decision, e := a.Query("except.example.org")
	if e != nil || !strings.Contains(decision, "DIRECT") {
		t.Fatal("missing exception in preview")
	}
	raw, e = a.Snapshot()
	if read(t, raw, e).Revision != current.Revision {
		t.Fatal("lost prior list")
	}
	if err := a.SelectRules(false); err != nil {
		t.Fatal(err)
	}
	raw, e = a.Snapshot()
	if read(t, raw, e).Rules {
		t.Fatal("manual global selection ignored")
	}
	if err := a.SelectRules(true); err != nil {
		t.Fatal(err)
	}
	if err := a.Forget(); err != nil {
		t.Fatal(err)
	}
	if a.SelectRules(true) == nil {
		t.Fatal("missing profile reactivated")
	}
}

func TestUnsafeRuleSources(t *testing.T) {
	a := bridge.OpenRules(t.TempDir())
	for _, url := range []string{"http://example.com/x", "file:///etc/hosts", "https://user:private@example.com/test", "https://127.0.0.1/x", "https://[::1]/a", "https://localhost/x", "rdpbroker://private", "https://[::ffff:127.0.0.1]/a"} {
		data, err := a.Preview("", url, 24)
		if err == nil || data != "" || strings.Contains(err.Error(), "private") {
			t.Fatal("accepted unsafe source or included secret in error")
		}
	}
}
