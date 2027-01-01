// Package systemd implements the installed Linux server's process handoff.
// Only the service manager and the service account can request a reload.
// No process in the unit can write the installed executable.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"golang.org/x/sys/unix"
)

const (
	successorEnv  = "RDP_BROKER_INHERIT"
	startTimeout  = 20 * time.Second
	reloadTimeout = 45 * time.Second
)

// Run serves one generation. On a successful reload systemd tracks the new
// main PID and leaves this process in the same unit until its sessions end.
// An explicit systemctl stop still terminates the entire control group.
func Run(ctx context.Context, cfg server.Config, args []string) error {
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	if os.Getenv("NOTIFY_SOCKET") == "" {
		return errors.New("-systemd requires a Type=notify unit")
	}
	// Remember the original path before an atomic rename gives the running
	// inode a "(deleted)" suffix in /proc/self/exe.
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	var inherited, ready *os.File
	if os.Getenv(successorEnv) == "1" {
		_ = os.Unsetenv(successorEnv)
		unix.CloseOnExec(3)
		unix.CloseOnExec(4)
		inherited = os.NewFile(3, "listener")
		ready = os.NewFile(4, "ready")
		defer ready.Close()
	}
	srv, err := start(cfg, inherited)
	if inherited != nil {
		_ = inherited.Close()
	}
	if err != nil {
		return err
	}
	var draining []*server.Server
	defer func() {
		_ = srv.Close()
		for _, old := range draining {
			_ = old.Close()
		}
	}()
	control, err := net.ListenUnix("unix", reloadAddr(dir, os.Getpid()))
	if err != nil {
		return err
	}
	defer control.Close()
	if ready != nil {
		if _, err := ready.Write([]byte{1}); err != nil {
			return fmt.Errorf("acknowledge handoff: %w", err)
		}
		_ = ready.Close()
	} else if err := notify("READY=1"); err != nil {
		return err
	}

	for {
		conn, err := acceptReload(ctx, srv, control)
		if err != nil {
			if ctx.Err() != nil || srv.Err() != nil {
				return srv.Err()
			}
			return err
		}
		// The only command on this private local socket is a reload of
		// the fixed executable with the original, file-based options.
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		var request [1]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil || request[0] != 1 {
			_ = conn.Close()
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(reloadTimeout))
		file, err := srv.Handoff()
		if err != nil {
			_ = conn.Close()
			return err
		}
		err = replace(ctx, exe, args, file)
		if err != nil {
			// Resume with the same in-memory configuration and original
			// listener. Do not wait for established sessions to finish.
			srv.LogStore().Logger("server").Error("service handoff failed", "err", err)
			resumed, resumeErr := start(cfg, file)
			_ = file.Close()
			_ = conn.Close()
			if resumeErr != nil {
				return fmt.Errorf("resume previous server: %w", resumeErr)
			}
			draining = append(draining, srv)
			live := draining[:0]
			for _, old := range draining {
				select {
				case <-old.Done():
					_ = old.Close()
				default:
					live = append(live, old)
				}
			}
			draining = live
			srv = resumed
			continue
		}
		_ = file.Close()
		_ = control.Close()
		_, _ = conn.Write([]byte{1})
		_ = conn.Close()
		select {
		case <-ctx.Done():
		case <-srv.Done():
		}
		for _, old := range draining {
			select {
			case <-ctx.Done():
			case <-old.Done():
			}
		}
		return srv.Err()
	}
}

func start(cfg server.Config, file *os.File) (*server.Server, error) {
	if file != nil {
		cfg.ListenTCP = func(string, string) (net.Listener, error) {
			return net.FileListener(file)
		}
	}
	srv, err := server.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		return nil, err
	}
	return srv, nil
}

func acceptReload(ctx context.Context, srv *server.Server, ln *net.UnixListener) (*net.UnixConn, error) {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-srv.Done():
		case <-done:
			return
		}
		_ = ln.Close()
	}()
	conn, err := ln.AcceptUnix()
	close(done)
	<-stopped
	return conn, err
}

func replace(ctx context.Context, exe string, args []string, listener *os.File) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd := exec.Command(exe, args...)
	// Give the successor the same parent (systemd). Otherwise systemd
	// cannot reliably track its exit while the old generation drains.
	var pidfd int
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_PARENT, PidFD: &pidfd}
	cmd.ExtraFiles = []*os.File{listener, w}
	cmd.Env = append(os.Environ(), successorEnv+"=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return err
	}
	defer cmd.Process.Release()
	defer unix.Close(pidfd)
	// Wait for actual startup, including exclusive replay and runtime state
	// leases. A successful fork or a running PID alone is insufficient.
	committed := false
	defer func() {
		if !committed {
			// Only the service manager can wait(2) on its child. Use the
			// pidfd to stop exactly this process and wait for lease release.
			_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
			_, _ = unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 2000)
		}
	}()
	if err := r.SetReadDeadline(time.Now().Add(startTimeout)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = r.Close() })
	defer stop()
	var ack [1]byte
	if _, err := io.ReadFull(r, ack[:]); err != nil || ack[0] != 1 {
		return errors.New("successor did not signal readiness")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := notify("MAINPID=" + strconv.Itoa(cmd.Process.Pid)); err != nil {
		return err
	}
	committed = true
	return nil
}

func runtimeDir() (string, error) {
	dir := os.Getenv("RUNTIME_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return "", errors.New("missing systemd RuntimeDirectory")
	}
	return securefile.ValidateExistingSafeDir(dir)
}

func reloadAddr(dir string, pid int) *net.UnixAddr {
	return &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, fmt.Sprintf("reload-%d.sock", pid))}
}

// Reload is the synchronous ExecReload helper. systemd supplies MAINPID.
// It reports failure if the old generation cannot start its successor.
func Reload() error {
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(os.Getenv("MAINPID"))
	if err != nil || pid <= 1 {
		return errors.New("missing systemd MAINPID")
	}
	conn, err := net.DialTimeout("unix", reloadAddr(dir, pid).String(), 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(reloadTimeout))
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 1 {
		return errors.New("service did not confirm handoff, check the service journal")
	}
	return nil
}

// notify sends from the actual main process (NotifyAccess=main). For a PID
// change, wait for the manager to consume the datagram before the old main
// process can exit, using the sd_notify_barrier pipe protocol.
func notify(msg string) error {
	addr := &net.UnixAddr{Net: "unixgram", Name: os.Getenv("NOTIFY_SOCKET")}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		return err
	}
	if msg == "READY=1" {
		return nil
	}
	// After MAINPID is sent the child may already be the main process.
	// A failed barrier must never cause us to kill that process.
	r, w, err := os.Pipe()
	if err == nil {
		defer r.Close()
		_, _, err = conn.WriteMsgUnix([]byte("BARRIER=1"), unix.UnixRights(int(w.Fd())), nil)
		_ = w.Close()
		if err == nil {
			_ = r.SetReadDeadline(time.Now().Add(5 * time.Second))
			var b [1]byte
			_, _ = r.Read(b[:])
		}
	}
	return nil
}
