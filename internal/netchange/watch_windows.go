package netchange

import (
	"sync"

	"golang.org/x/sys/windows"
)

// Windows callbacks are permanent, so allocate them once. Serialize
// registrations separately from delivery: CancelMibChangeNotify2 waits
// for in-progress callbacks and must never hold a lock they need.
var changes struct {
	sync.Mutex
	listeners sync.Map
	users     int
	address   windows.Handle
	route     windows.Handle
}

func broadcast() {
	changes.listeners.Range(func(key, _ any) bool {
		signal(key.(chan struct{}))
		return true
	})
}

var addressCallback = windows.NewCallback(func(_ uintptr, _ uintptr, kind uint32) uintptr {
	if kind == windows.MibAddInstance || kind == windows.MibDeleteInstance {
		broadcast()
	}
	return 0
})

var routeCallback = windows.NewCallback(func(_ uintptr, row *windows.MibIpForwardRow2, kind uint32) uintptr {
	// Include split default routes but exclude individual destination routes.
	if kind != windows.MibInitialNotification && row != nil && row.DestinationPrefix.PrefixLength <= 1 {
		broadcast()
	}
	return 0
})

func subscribe(events chan struct{}) (func(), error) {
	changes.Lock()
	defer changes.Unlock()
	if changes.users == 0 {
		if err := windows.NotifyUnicastIpAddressChange(windows.AF_UNSPEC, addressCallback, nil, false, &changes.address); err != nil {
			return nil, err
		}
		if err := windows.NotifyRouteChange2(windows.AF_UNSPEC, routeCallback, nil, false, &changes.route); err != nil {
			windows.CancelMibChangeNotify2(changes.address)
			return nil, err
		}
	}
	changes.users++
	changes.listeners.Store(events, true)
	return func() {
		changes.Lock()
		defer changes.Unlock()
		changes.listeners.Delete(events)
		changes.users--
		if changes.users == 0 {
			windows.CancelMibChangeNotify2(changes.route)
			windows.CancelMibChangeNotify2(changes.address)
		}
	}, nil
}
