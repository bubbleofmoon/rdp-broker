package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

// SignalContext returns a context that cancels when a signal arrives on sigCh.
// Calling the returned CancelFunc cancels the context and waits for the signal
// watcher goroutine (if any) to exit so callers do not leak goroutines.
func SignalContext(sigCh <-chan os.Signal) (context.Context, context.CancelFunc) {
	return SignalOrDoneContext(sigCh, nil)
}

// SignalOrDoneContext cancels on a signal or when shutdown starts. Its cancel
// function waits for the watcher to exit.
func SignalOrDoneContext(sigCh <-chan os.Signal, doneCh <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	if sigCh == nil && doneCh == nil {
		return ctx, cancel
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-sigCh:
			cancel()
		case <-doneCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		cancel()
		<-done
	}
}

// NewLogStore validates levelStr and constructs an obs.LogStore writing plain
// logs to plainWriter (when non-nil).
func NewLogStore(levelStr string, plainWriter io.Writer) (*obs.LogStore, error) {
	if strings.TrimSpace(levelStr) != "" {
		if _, err := obs.ParseLogLevel(levelStr); err != nil {
			return nil, err
		}
	}
	return obs.NewLogStore(obs.LogStoreOptions{
		LevelString: levelStr,
		PlainWriter: plainWriter,
	}), nil
}

// ConfirmUpdate accepts one explicit y or Y. A PowerShell pipeline can
// prefix its first line with a UTF-8 byte-order mark.
func ConfirmUpdate(input io.Reader) bool {
	line, err := bufio.NewReaderSize(input, 128).ReadSlice('\n')
	if err != nil && err != io.EOF {
		return false
	}
	reply := strings.TrimSpace(strings.TrimPrefix(string(line), "\ufeff"))
	return reply == "y" || reply == "Y"
}

// RunUpdate executes a self-update check/download/swap using opts, prints status
// messages to stdout, and prints restartHint (if non-empty) after a successful
// update.
func RunUpdate(ctx context.Context, opts updater.Options, stdout io.Writer, restartHint string) error {
	binName := opts.Role.BinaryName()
	fmt.Fprintf(stdout, "Checking for %s updates (current: %s)...\n", binName, opts.CurrentVersion)
	res, err := updater.New(opts).Update(ctx, "", "")
	if err != nil {
		return err
	}
	if res.LauncherOnly {
		fmt.Fprintf(stdout, "Windows launcher repaired for %s.\n", res.LatestVersion)
		return nil
	}
	if !res.Updated {
		if res.LatestVersion != "" {
			fmt.Fprintf(stdout, "%s %s is already up to date (latest: %s).\n", binName, res.CurrentVersion, res.LatestVersion)
		} else {
			fmt.Fprintf(stdout, "No newer stable release found (current: %s).\n", res.CurrentVersion)
		}
		return nil
	}
	fmt.Fprintf(stdout, "Updated %s from %s to %s (%s).\n", binName, res.CurrentVersion, res.LatestVersion, res.TargetPath)
	if strings.TrimSpace(restartHint) != "" {
		fmt.Fprintln(stdout, restartHint)
	}
	return nil
}
