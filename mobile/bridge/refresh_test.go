package bridge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIntervalChangeDoesNotRequireURLOrChangeRoutes(t *testing.T) {
	dir := t.TempDir()
	c := OpenRules(dir)
	if c.ChangeInterval(12, "") == nil {
		t.Fatal("no subscription")
	}
	saved := record{Revision: "previous", Text: "IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,VPN", URL: "https://example.test/list?private-query", Hours: 24, Last: 100, Enabled: true}
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte(encode(saved)), 0600); err != nil {
		t.Fatal(err)
	}
	check := func() snapshot {
		t.Helper()
		raw, err := c.Snapshot()
		var s snapshot
		if err != nil || strings.Contains(raw, "private-query") || json.Unmarshal([]byte(raw), &s) != nil {
			t.Fatal("unsafe or broken snapshot")
		}
		return s
	}
	prev := check()
	for _, hours := range []int64{-1, 0, 169} {
		if err := c.ChangeInterval(hours, prev.Revision); err == nil {
			t.Fatal("invalid interval")
		}
	}
	err := c.refresh(true, time.Now, func(string) (string, error) {
		if err := OpenRules(dir).ChangeInterval(12, prev.Revision); err != nil {
			t.Fatal(err)
		}
		return "IP-CIDR,192.168.0.0/16,DIRECT", nil
	})
	if !errors.Is(err, errStale) || !errors.Is(c.ChangeInterval(48, prev.Revision), errStale) {
		t.Fatal("stale update committed")
	}
	next := check()
	if next.RouteID == "" || prev.RouteID != next.RouteID || !next.Rules || next.Hours != 12 || next.Next != 100+12*3600 || next.Revision == prev.Revision {
		t.Fatal("schedule update failed")
	}
	if err := c.SelectRules(false); err != nil {
		t.Fatal(err)
	}
	if check().RouteID == next.RouteID {
		t.Fatal("global and split routes must be distinct")
	}
}

func TestSubscriptionRejectsReservedAddressesBeforeDownload(t *testing.T) {
	for _, host := range []string{"[::ffff:127.0.0.1]", "[64:ff9b::c0a8:1]", "198.18.0.1", "100.64.1.1", "192.0.2.1", "[2001:db8::1]", "[fc00::1]", "0.0.0.1", "127.0.0.1"} {
		if _, err := sourceURL("https://" + host + "/private"); !errors.Is(err, errSource) {
			t.Errorf("accepted reserved host %q", host)
		}
	}
}

// Use the persisted app format and a controlled transport so the update test
// never downloads a list or relies on a public network.
func TestSubscriptionKeepsPriorRulesOnFailure(t *testing.T) {
	dir := t.TempDir()
	base := int64(1_800_000_000)
	saved := record{Revision: "fixture", Text: "IP-CIDR,192.0.2.0/24,VPN\nFINAL,DIRECT", URL: "https://example.test/list?private-query", Hours: 24, Last: base, Enabled: true}
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte(encode(saved)), 0600); err != nil {
		t.Fatal(err)
	}
	c := OpenRules(dir)
	clock := base + 100
	now := func() time.Time { return time.Unix(clock, 0) }
	never := func(string) (string, error) { t.Fatal("early network request"); return "", nil }
	if err := c.refresh(false, now, never); err != nil {
		t.Fatal(err)
	}
	clock = base + 24*3600
	for _, body := range []string{"", "DOMAIN,test.example,DIRECT", "IP-CIDR,192.0.2.0/24,VPN\n@@/except/", "IP-CIDR,invalid,VPN"} {
		err := c.refresh(true, now, func(string) (string, error) { return body, nil })
		if !errors.Is(err, errInvalid) {
			t.Fatal("accepted unusable download")
		}
		s, e := c.Snapshot()
		if e != nil || !strings.Contains(s, "192.0.2.0/24") || strings.Contains(s, "private-query") || !strings.Contains(s, `"last":1800000000`) {
			t.Fatal("previous settings or privacy lost")
		}
	}
	if err := c.refresh(false, now, never); err != nil {
		t.Fatal(err)
	}
	clock += 3600
	if err := c.refresh(false, now, func(string) (string, error) { return "IP-CIDR6,2001:db8::/32,PROXY\nFINAL,DIRECT", nil }); err != nil {
		t.Fatal(err)
	}
	result, e := c.Snapshot()
	if e != nil || !strings.Contains(result, "2001:db8::/32") || strings.Contains(result, "192.0.2.0/24") {
		t.Fatal("new data not activated")
	}
	if err := c.refresh(true, now, func(string) (string, error) {
		if err := OpenRules(dir).SelectRules(false); err != nil {
			t.Fatal(err)
		}
		return saved.Text, nil
	}); !errors.Is(err, errStale) {
		t.Fatal("a completed old request overwrote a mode change")
	}
	result, e = c.Snapshot()
	if e != nil || !strings.Contains(result, `"rules":false`) {
		t.Fatal("manual mode lost")
	}
}
