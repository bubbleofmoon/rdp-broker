// Package testutil contains shared test fixtures.
package testutil

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

// AdminTLSClient uses the live record just like an authorized local operator.
func AdminTLSClient(t testing.TB, path string) *http.Client {
	t.Helper()
	st, err := adminapi.LookupLiveRuntimeState(path)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := proto.ParseCertPin(st.CertPin)
	if err != nil {
		t.Fatal(err)
	}
	id := []byte(st.ClientIdentity)
	pair, err := tls.X509KeyPair(id, id)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			Certificates:          []tls.Certificate{pair},
			MinVersion:            tls.VersionTLS12,
			InsecureSkipVerify:    true, // Authenticate the fixture by its exact certificate.
			VerifyPeerCertificate: proto.VerifyPeerCertPin(pin),
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}
}
