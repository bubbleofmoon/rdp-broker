package systemd

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"golang.org/x/sys/unix"
)

func TestDashboardUpdateOnlyDelegatesConfirmedVersion(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(pair[0]), "launcher")
	defer parent.Close()
	fd := os.NewFile(uintptr(pair[1]), "dashboard")
	conn, err := net.FileConn(fd)
	_ = fd.Close()
	if err != nil {
		t.Fatal(err)
	}
	delegate := &DashboardUpdater{conn: conn}
	defer delegate.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	calls := make(chan string, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveUpdates(ctx, parent, func(_ context.Context, target string) (updater.UpdateResult, error) {
			calls <- target
			if target == "v1.2.3" {
				return updater.UpdateResult{}, errors.New("rejected by systemd")
			}
			return updater.UpdateResult{Updated: true, LatestVersion: target}, nil
		})
	}()
	if _, err := delegate.Update(ctx, "", ""); err == nil {
		t.Fatal("empty confirmation delegated")
	}
	if _, err := delegate.Update(ctx, "", "v1.2.3"); err == nil {
		t.Fatal("reload failure reported success")
	}
	res, err := delegate.Update(ctx, "", "v1.2.4")
	if err != nil || !res.Updated || res.LatestVersion != "v1.2.4" {
		t.Fatalf("unexpected update response %+v, %v", res, err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("launcher did not finish after one successful update")
	}
	if <-calls != "v1.2.3" || <-calls != "v1.2.4" {
		t.Fatal("launcher changed the confirmed version")
	}
}
