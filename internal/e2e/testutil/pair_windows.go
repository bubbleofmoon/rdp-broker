package testutil

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// SignedWindowsFixture serves just the pinned public release files from
// the disposable runner. The app still authenticates the original proof.
type SignedWindowsFixture string

func (f SignedWindowsFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	var body io.ReadCloser
	switch name := filepath.Base(req.URL.Path); name {
	case "latest":
		body = io.NopCloser(strings.NewReader(`{"tag_name":"v0.7.5"}`))
	case "rdp-broker-windows-amd64.exe", "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore.json":
		file, err := os.Open(filepath.Join(string(f), name))
		if err != nil {
			return nil, err
		}
		body = file
	default:
		return nil, fmt.Errorf("unexpected download %q", name)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: body, Header: make(http.Header), ContentLength: -1, Request: req}, nil
}
