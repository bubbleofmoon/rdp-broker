package proto

import (
	"errors"
	"io"
	"regexp"
)

// ClientInfo is optional, self-reported telemetry on an authenticated
// session. Its process nonce is never a credential or an exported client ID.
type ClientInfo struct {
	Instance [16]byte `json:"-"`
	App      string   `json:"-"`
	System   string   `json:"-"`
}

const (
	StreamTypeClientInfo byte = 0x04
	clientInfoVersion         = 1
	clientInfoHeader          = 20 // type, version, 16-byte nonce, two label lengths
	maxAppLabel               = 24
	maxSystemLabel            = 40
	maxClientInfo             = clientInfoHeader + maxAppLabel + maxSystemLabel
)

var (
	appLabel         = regexp.MustCompile(`^(dev|unknown|v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})$`)
	systemLabel      = regexp.MustCompile(`^(Windows (NT|Server|10|11)|Linux|macOS|Ubuntu|Debian|OpenWrt|Alpine|Fedora|Rocky|RHEL|CentOS|Android|iOS|FreeBSD|Other)( [0-9]{1,6}(\.[0-9]{1,6}){0,3})?$`)
	errBadClientInfo = errors.New("invalid client report")
)

// NewClientInfo omits arbitrary build suffixes and custom system labels.
func NewClientInfo(id [16]byte, app, system string) ClientInfo {
	if len(app) > maxAppLabel || !appLabel.MatchString(app) {
		app = "unknown"
	}
	if len(system) > maxSystemLabel || !systemLabel.MatchString(system) {
		system = "Other"
	}
	return ClientInfo{Instance: id, App: app, System: system}
}

// Valid rejects unbounded labels and control characters, including on
// locally generated reports. Invalid metadata never affects admission.
func (v ClientInfo) Valid() bool {
	return v.Instance != [16]byte{} && len(v.App) <= maxAppLabel && len(v.System) <= maxSystemLabel &&
		appLabel.MatchString(v.App) && systemLabel.MatchString(v.System)
}

func WriteClientInfo(w io.Writer, v ClientInfo) error {
	if !v.Valid() {
		return errBadClientInfo
	}
	var buf [maxClientInfo]byte
	buf[0], buf[1] = StreamTypeClientInfo, clientInfoVersion
	copy(buf[2:18], v.Instance[:])
	buf[18], buf[19] = byte(len(v.App)), byte(len(v.System))
	n := clientInfoHeader + copy(buf[clientInfoHeader:], v.App)
	n += copy(buf[n:], v.System)
	written, err := w.Write(buf[:n])
	if err == nil && written != n {
		return io.ErrShortWrite
	}
	return err
}

// ReadClientInfo consumes exactly one bounded record and its end of stream.
// The caller applies the normal stream header deadline.
func ReadClientInfo(r io.Reader) (ClientInfo, error) {
	var v ClientInfo
	buf, err := io.ReadAll(io.LimitReader(r, maxClientInfo+1))
	if err != nil || len(buf) < clientInfoHeader || len(buf) > maxClientInfo || buf[0] != StreamTypeClientInfo || buf[1] != clientInfoVersion {
		return v, errBadClientInfo
	}
	split := clientInfoHeader + int(buf[18])
	if split+int(buf[19]) != len(buf) {
		return v, errBadClientInfo
	}
	copy(v.Instance[:], buf[2:18])
	v.App, v.System = string(buf[clientInfoHeader:split]), string(buf[split:])
	if !v.Valid() {
		return ClientInfo{}, errBadClientInfo
	}
	return v, nil
}
