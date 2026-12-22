package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// OpenWrtPolicy talks to the firmware's UCI tools over a private, short-lived
// delta directory. Never reload PassWall or write a global or ACL section.
type OpenWrtPolicy struct{}

const (
	policyPath = "/etc/config/passwall"
	localUCI   = "/sbin/uci"
	maxPolicy  = 2 << 20
)

var errPolicy = errors.New("cannot read or update PassWall configuration")

func commandOutput(ctx context.Context, cmd string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, cmd, args...)
	stdout, err := p.StdoutPipe()
	if err != nil || p.Start() != nil {
		return nil, errPolicy
	}
	b, err := io.ReadAll(io.LimitReader(stdout, maxPolicy+1))
	if err != nil || len(b) > maxPolicy {
		cancel()
	}
	if p.Wait() != nil || err != nil || len(b) > maxPolicy {
		return nil, errPolicy
	}
	return b, nil
}

func hasBinary(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0
}

// Refuse writes while either the CLI or any LuCI session has unpublished
// changes. Their staged values belong to the other operator.
func stagedChanges() bool {
	for _, pattern := range []string{"/tmp/.uci/passwall", "/var/run/rpcd/uci-*/passwall", "/tmp/run/rpcd/uci-*/passwall"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			return true
		}
		for _, p := range files {
			if f, err := os.Lstat(p); err != nil || !f.Mode().IsRegular() || f.Size() != 0 {
				return true
			}
		}
	}
	return false
}

func (OpenWrtPolicy) Load(ctx context.Context) (PassWallConfig, error) {
	if !hasBinary(localUCI) {
		return PassWallConfig{}, errPolicy
	}
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(policyPath)); err != nil {
		return PassWallConfig{}, errPolicy
	}
	if err := securefile.ValidateSafeTargetFile(policyPath); err != nil {
		return PassWallConfig{}, errPolicy
	}
	if stagedChanges() {
		return PassWallConfig{Pending: true}, nil
	}
	// Removal of PassWall can leave its UCI file behind. Inspect that file
	// for references and ownership even when its init script is gone.
	if _, err := os.Lstat(policyPath); errors.Is(err, os.ErrNotExist) {
		return PassWallConfig{Unavailable: true}, nil
	} else if err != nil {
		return PassWallConfig{}, errPolicy
	}
	b, err := commandOutput(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"passwall"}`)
	var config struct {
		Values map[string]map[string]any `json:"values"`
	}
	if err != nil || json.Unmarshal(b, &config) != nil || config.Values == nil {
		return PassWallConfig{}, errPolicy
	}
	return PassWallConfig{Sections: config.Values, Xray: hasBinary("/usr/bin/xray"), SingBox: hasBinary("/usr/bin/sing-box"),
		Unavailable: !hasBinary("/etc/init.d/passwall")}, nil
}

func (p OpenWrtPolicy) Change(ctx context.Context, ch NodeChange) error {
	// Snapshot before loading UCI so an edit during either the ownership
	// check or staging is detected before the native commit.
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(policyPath)); err != nil {
		return errPolicy
	}
	previous, err := securefile.ReadRegularFileNoFollow(policyPath, maxPolicy)
	if err != nil {
		return errPolicy
	}
	config, err := p.Load(ctx)
	if err != nil {
		return err
	}
	if err := ch.check(config); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("/tmp", "rdp-broker-uci-")
	if err != nil {
		return errPolicy
	}
	defer os.Remove(dir)
	defer os.Remove(filepath.Join(dir, "passwall"))
	run := func(command, arg string) error {
		_, err := commandOutput(ctx, localUCI, "-q", "-t", dir, command, arg)
		return err
	}
	section := "passwall." + ch.ID
	switch {
	case ch.Remove:
		if run("delete", section) != nil {
			return errPolicy
		}
	case ch.PreviousPort == 0:
		if run("set", section+"=nodes") != nil {
			return errPolicy
		}
		options := ch.options()
		for _, key := range []string{"type", "protocol", "address", "port", "remarks", "rdp_broker_id"} {
			if run("set", section+"."+key+"="+options[key]) != nil {
				return errPolicy
			}
		}
	default:
		if run("set", section+".port="+strconv.Itoa(ch.Port)) != nil {
			return errPolicy
		}
	}
	now, err := securefile.ReadRegularFileNoFollow(policyPath, maxPolicy)
	if err != nil || !bytes.Equal(previous, now) || stagedChanges() {
		return errNodeConflict
	}
	return run("commit", "passwall")
}
