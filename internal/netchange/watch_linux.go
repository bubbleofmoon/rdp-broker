package netchange

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func routeSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	addr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE,
	}
	if err = unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func relevant(data []byte) bool {
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case unix.RTM_NEWADDR, unix.RTM_DELADDR:
			return true
		case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
			// rtmsg.rtm_dst_len includes both default and split defaults.
			if len(m.Data) >= unix.SizeofRtMsg && m.Data[1] <= 1 {
				return true
			}
		}
	}
	return false
}
