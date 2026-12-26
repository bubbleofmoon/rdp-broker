//go:build linux || darwin

package netchange

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func subscribe(events chan struct{}) (func(), error) {
	fd, err := routeSocket()
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Register the socket with Go's poller. Closing it wakes a blocked
	// reader, even if the machine never sees another interface event.
	file := os.NewFile(uintptr(fd), "network events")
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer close(events)
		buf := make([]byte, 16<<10)
		for {
			n, err := file.Read(buf)
			if errors.Is(err, unix.ENOBUFS) {
				signal(events)
				continue
			}
			if err != nil {
				return
			}
			if relevant(buf[:n]) {
				signal(events)
			}
		}
	}()
	return func() {
		file.Close()
		<-stopped
	}, nil
}
