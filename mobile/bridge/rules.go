package bridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/netpolicy"
	"github.com/bubbleofmoon/rdp-broker/mobile/policy"
	"golang.org/x/sys/unix"
)

const defaultHours = 24

var (
	errSettings = errors.New("unable to read or save private routing settings")
	errStale    = errors.New("the preview expired; review the list again")
	errFetch    = errors.New("rule download failed; previous settings retained")
	errSource   = errors.New("a public HTTPS URL or one pasted list is required")
	errInvalid  = errors.New("list cannot be applied as system routes")
)

// Only the app's private no-backup directory (or shared iOS app group) is
// used. Personal connection credentials live in the native protected store.
type Rules struct {
	dir     string
	mu      sync.Mutex
	preview *candidate
}
type candidate struct {
	list  *policy.List
	data  record
	token string
	base  string
}
type record struct {
	Revision      string
	Text, URL     string
	Hours         int64
	Enabled       bool
	Last, Attempt int64
	Failure       string
}
type snapshot struct {
	Revision string        `json:"revision"`
	RouteID  string        `json:"routeID"`
	Rules    bool          `json:"rules"`
	Ready    bool          `json:"ready"`
	Hours    int64         `json:"hours"`
	Last     int64         `json:"last"`
	Next     int64         `json:"next"`
	Source   string        `json:"source"`
	Error    string        `json:"error"`
	Routes   []string      `json:"routes"`
	Stats    policy.Report `json:"stats"`
	Token    string        `json:"token,omitempty"`
}

// OpenRules takes a native app-private directory, never data from the list.
func OpenRules(privateDir string) *Rules { return &Rules{dir: privateDir} }

// Lock across the containing app, VPN extension and update worker. Network
// requests happen outside this lock and commit against the observed revision.
func (r *Rules) withRecord(fn func(*record) error) (record, error) {
	var data record
	if !filepath.IsAbs(r.dir) || os.MkdirAll(r.dir, 0700) != nil {
		return data, errSettings
	}
	f, err := os.OpenFile(filepath.Join(r.dir, "policy.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return data, errSettings
	}
	defer f.Close()
	if unix.Flock(int(f.Fd()), unix.LOCK_EX) != nil {
		return data, errSettings
	}
	name := filepath.Join(r.dir, "routes.json")
	current, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err == nil {
		const maxSaved = policy.MaxSource*6 + 65536
		b, e := io.ReadAll(io.LimitReader(current, maxSaved+1))
		current.Close()
		if e != nil || len(b) > maxSaved || json.Unmarshal(b, &data) != nil || data.Revision == "" || data.Hours < 1 || data.Hours > 168 {
			return record{}, errSettings
		}
	} else if errors.Is(err, os.ErrNotExist) {
		data.Hours = defaultHours
	} else {
		return data, errSettings
	}
	if fn == nil {
		return data, nil
	}
	if err = fn(&data); err != nil {
		return record{}, err
	}
	data.Revision = rand.Text()
	b, err := json.Marshal(data)
	if err != nil {
		return record{}, errSettings
	}
	tmp, err := os.CreateTemp(r.dir, ".rules-*")
	if err != nil {
		return record{}, errSettings
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil || closeErr != nil || os.Rename(tmp.Name(), name) != nil {
		return record{}, errSettings
	}
	return data, nil
}

func encode(x any) string { b, _ := json.Marshal(x); return string(b) }

func routesOf(list *policy.List) ([]string, error) {
	plans, err := list.Plan()
	if err != nil {
		return nil, err
	}
	prefixes := make([]string, len(plans))
	for i, p := range plans {
		prefixes[i] = p.String()
	}
	return prefixes, nil
}

func (data record) next() int64 {
	if data.URL == "" {
		return 0
	}
	if data.Failure != "" {
		return data.Attempt + 3600
	}
	return data.Last + data.Hours*3600
}

// Snapshot exposes a host label, never the subscription URL, token or input.
func (r *Rules) Snapshot() (string, error) {
	d, err := r.withRecord(nil)
	if err != nil {
		return "", err
	}
	v := snapshot{Revision: d.Revision, Rules: d.Enabled, Hours: d.Hours, Last: d.Last, Next: d.next(), Error: d.Failure, Routes: []string{"0.0.0.0/0", "::/0"}}
	if d.URL != "" {
		u, err := sourceURL(d.URL)
		if err != nil {
			return "", errSettings
		}
		v.Source = u.Hostname()
	}
	if d.Text != "" {
		list, err := policy.Parse([]byte(d.Text))
		if err != nil {
			return "", errSettings
		}
		routes, err := routesOf(list)
		if err != nil {
			return "", errSettings
		}
		v.Ready = true
		v.Stats = list.Report
		if d.Enabled {
			v.Routes = routes
		}
	} else if d.Enabled {
		return "", errSettings
	}
	// Schedule edits and failed refreshes change Revision without changing
	// any routes. Only a changed route set needs a reconnect prompt.
	digest := sha256.Sum256([]byte(strings.Join(v.Routes, "\n")))
	v.RouteID = hex.EncodeToString(digest[:])
	return encode(v), nil
}

// Preview accepts exactly one source. Only an explicit Apply can save it.
func (r *Rules) Preview(text, source string, hours int64) (string, error) {
	r.mu.Lock()
	r.preview = nil
	r.mu.Unlock()
	if hours < 1 || hours > 168 || len(text) > policy.MaxSource {
		return "", errSource
	}
	source = strings.TrimSpace(source)
	if (strings.TrimSpace(text) == "") == (source == "") {
		return "", errSource
	}
	old, err := r.withRecord(nil)
	if err != nil {
		return "", err
	}
	if source != "" {
		text, err = download(source)
		if err != nil {
			return "", err
		}
	}
	x, err := policy.Parse([]byte(text))
	if err != nil {
		return "", errInvalid
	}
	c := &candidate{list: x, base: old.Revision, data: record{Text: text, URL: source, Hours: hours, Enabled: true}}
	routes, err := routesOf(x)
	v := snapshot{Ready: err == nil, Routes: routes, Hours: hours, Stats: x.Report}
	if err == nil {
		c.token = rand.Text()
		v.Token = c.token
	} else {
		v.Error = err.Error()
	}
	r.mu.Lock()
	r.preview = c
	r.mu.Unlock()
	return encode(v), nil
}

func (r *Rules) Query(host string) (string, error) {
	r.mu.Lock()
	p := r.preview
	r.mu.Unlock()
	var x *policy.List
	if p != nil {
		x = p.list
	} else {
		d, err := r.withRecord(nil)
		if err != nil {
			return "", err
		}
		x, err = policy.Parse([]byte(d.Text))
		if err != nil {
			return "", errInvalid
		}
	}
	m, err := x.Lookup(host)
	if err != nil {
		return "", err
	}
	return encode(m), nil
}

func (r *Rules) CancelPreview() { r.mu.Lock(); r.preview = nil; r.mu.Unlock() }

func (r *Rules) Apply(token string) error {
	r.mu.Lock()
	c := r.preview
	if c == nil || token == "" || c.token != token {
		r.mu.Unlock()
		return errStale
	}
	r.preview = nil
	r.mu.Unlock()
	_, err := r.withRecord(func(d *record) error {
		if d.Revision != c.base {
			return errStale
		}
		*d = c.data
		d.Last = time.Now().Unix()
		d.Attempt = d.Last
		return nil
	})
	return err
}
func (r *Rules) SelectRules(enable bool) error {
	_, err := r.withRecord(func(d *record) error {
		if enable {
			x, err := policy.Parse([]byte(d.Text))
			if err != nil {
				return errInvalid
			}
			if _, err = x.Plan(); err != nil {
				return errInvalid
			}
		}
		d.Enabled = enable
		return nil
	})
	return err
}

// ChangeInterval updates the displayed subscription without disclosing
// its URL or allowing a stale dialog to edit a replacement subscription.
func (r *Rules) ChangeInterval(hours int64, revision string) error {
	if hours < 1 || hours > 168 || revision == "" {
		return errSource
	}
	_, err := r.withRecord(func(d *record) error {
		if d.Revision != revision {
			return errStale
		}
		if d.URL == "" {
			return errSource
		}
		d.Hours = hours
		return nil
	})
	return err
}

func (r *Rules) Forget() error {
	r.CancelPreview()
	_, err := r.withRecord(func(d *record) error {
		*d = record{Hours: defaultHours}
		return nil
	})
	return err
}

func (r *Rules) Refresh(force bool) error {
	return r.refresh(force, time.Now, download)
}
func (r *Rules) refresh(force bool, now func() time.Time, fetch func(string) (string, error)) error {
	old, err := r.withRecord(nil)
	if err != nil {
		return err
	}
	if old.URL == "" || !force && old.next() > now().Unix() {
		return nil
	}
	text, failure := fetch(old.URL)
	if failure == nil {
		x, e := policy.Parse([]byte(text))
		if e == nil {
			_, e = x.Plan()
		}
		if e != nil {
			failure = errInvalid
		}
	} else {
		failure = errFetch
	}
	_, err = r.withRecord(func(d *record) error {
		if d.Revision != old.Revision {
			return errStale
		}
		d.Attempt = now().Unix()
		if failure != nil {
			d.Failure = failure.Error()
		} else {
			d.Last = d.Attempt
			d.Text = text
			d.Failure = ""
		}
		return nil
	})
	if err != nil {
		return err
	}
	return failure
}

func sourceURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, errSource
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" {
		return nil, errSource
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return nil, errSource
	}
	if ip, e := netip.ParseAddr(h); e == nil && !netpolicy.Public(ip) {
		return nil, errSource
	}
	return u, nil
}

// Pin one validated numeric destination per request. Never redirect a
// private subscription path to a different origin or write it into errors.
func download(raw string) (string, error) {
	u, err := sourceURL(raw)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(addrs) == 0 {
		return "", errFetch
	}
	for _, addr := range addrs {
		if !netpolicy.Public(addr) {
			return "", errSource
		}
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errFetch
			}
			for _, ip := range addrs {
				c, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
			}
			return nil, errFetch
		}}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errSource
	}
	res, err := c.Do(req)
	if err != nil {
		return "", errFetch
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > policy.MaxSource {
		return "", errFetch
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, policy.MaxSource+1))
	if err != nil || len(b) > policy.MaxSource {
		return "", errFetch
	}
	return string(b), nil
}
