package bridge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
