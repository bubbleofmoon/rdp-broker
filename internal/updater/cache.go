package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const maxUpdateCacheBytes = 64 << 10

type cacheEntry struct {
	ETag          string    `json:"etag,omitempty"`
	LatestVersion string    `json:"latest_version,omitempty"`
	ReleaseURL    string    `json:"release_url,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

func (u *Updater) cachePath() string {
	if p := strings.TrimSpace(u.opts.CachePath); p != "" {
		return p
	}
	dir, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "rdp-broker", "update-check.json")
}

func readCache(path string) (cacheEntry, bool) {
	if path == "" {
		return cacheEntry{}, false
	}
	data, err := securefile.ReadOwnerOnlyFile(path, maxUpdateCacheBytes)
	if err != nil {
		return cacheEntry{}, false
	}
	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return cacheEntry{}, false
	}
	return entry, true
}

func writeCache(path string, entry cacheEntry) {
	if strings.TrimSpace(path) == "" {
		return
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	_ = securefile.WriteOwnerOnlyFile(path, data)
}
