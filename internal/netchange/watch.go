// Package netchange observes local address and route changes. It sends no
// probes, stores no addresses and never alters the host's network settings.
package netchange

import (
	"errors"
	"time"
)

// Watch groups notifications from a single network switch. A slow observer
// never blocks the OS.
func Watch(done <-chan struct{}, changed func()) error {
	events := make(chan struct{}, 1)
	stop, err := subscribe(events)
	if err != nil {
		return err
	}
	defer stop()
	return dispatch(done, events, changed)
}

func signal(events chan struct{}) {
	select {
	case events <- struct{}{}:
	default:
	}
}

func dispatch(done, events <-chan struct{}, changed func()) error {
	const settle = 500 * time.Millisecond
	var first, quiet <-chan time.Time
	var again bool
	for {
		select {
		case <-done:
			return nil
		case _, ok := <-events:
			if !ok {
				return errors.New("network event stream stopped")
			}
			if quiet != nil {
				// Let the replacement dial run while the route is still
				// changing, then wake once more after it settles.
				quiet, again = time.After(settle), true
			} else if first == nil {
				first = time.After(200 * time.Millisecond)
			}
			continue
		case <-first:
			first, quiet, again = nil, time.After(settle), false
		case <-quiet:
			quiet = nil
			if !again {
				continue
			}
		}
		select {
		case <-done:
			return nil
		default:
			changed()
		}
	}
}
