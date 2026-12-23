package client

import (
	"crypto/rand"
	"regexp"
	"sync"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

var runningClient struct {
	sync.Once
	report proto.ClientInfo
}

var releaseNumber = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){0,3}`)

// All pools in this process share a nonce. It is not written to the profile,
// derived from a machine identifier, or reused by another process.
func clientReport(cfg Config) proto.ClientInfo {
	if cfg.Insecure || len(cfg.CertPins) == 0 {
		return proto.ClientInfo{}
	}
	runningClient.Do(func() {
		var id [16]byte
		_, _ = rand.Read(id[:])
		runningClient.report = proto.NewClientInfo(id, version.Version, systemRelease())
	})
	return runningClient.report
}
