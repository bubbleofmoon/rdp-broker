package proto

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
)

// MaxDatagram is the largest ordinary IPv4 UDP payload. A local SOCKS
// datagram must also fit its address header within the packet limit.
const MaxDatagram = 65507

const (
	smallDatagramPayloadMax = 2048
	smallDatagramBufSize    = 2 + smallDatagramPayloadMax
	largeDatagramBufSize    = 2 + MaxDatagram
)

var (
	smallDatagramPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallDatagramBufSize)
			return &b
		},
	}
	largeDatagramPool = sync.Pool{
		New: func() any {
			b := make([]byte, largeDatagramBufSize)
			return &b
		},
	}
)

var ErrDatagram = errors.New("invalid or oversized datagram")

// ParseUDPSource accepts numeric addresses, including the unspecified
// address and port used when a client has not opened its socket yet.
func ParseUDPSource(raw []byte) (netip.AddrPort, error) {
	if !(len(raw) == 7 && raw[0] == 1 || len(raw) == 19 && raw[0] == 4) {
		return netip.AddrPort{}, ErrDatagram
	}
	ip, ok := netip.AddrFromSlice(raw[1 : len(raw)-2])
	if !ok {
		return netip.AddrPort{}, ErrDatagram
	}
	return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(raw[len(raw)-2:])), nil
}

// SplitSOCKSDatagram returns views into packet. No fragment reassembly.
func SplitSOCKSDatagram(packet []byte) (addr, payload []byte, err error) {
	if len(packet) < 5 || len(packet) > MaxDatagram || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return nil, nil, ErrDatagram
	}
	var n int
	switch packet[3] {
	case 1:
		n = 7
	case 4:
		n = 19
	case 3:
		n = 4 + int(packet[4])
	default:
		return nil, nil, ErrDatagram
	}
	if len(packet) < 3+n {
		return nil, nil, ErrDatagram
	}
	raw := packet[3 : 3+n]
	if binary.BigEndian.Uint16(raw[n-2:]) == 0 {
		return nil, nil, ErrDatagram
	}
	if raw[0] == 3 {
		if err := validateSOCKS5Domain(raw[2 : n-2]); err != nil {
			return nil, nil, ErrDatagram
		}
	}
	return raw, packet[3+n:], nil
}

// Each datagram stream has one fixed destination. Only the length and
// payload travel on it after the initial status. Zero-length UDP is valid.
func WriteDatagram(w io.Writer, payload []byte) error {
	if len(payload) > MaxDatagram {
		return ErrDatagram
	}
	pool := &largeDatagramPool
	if len(payload) <= smallDatagramPayloadMax {
		pool = &smallDatagramPool
	}
	bufPtr := pool.Get().(*[]byte)
	total := 2 + len(payload)
	data := (*bufPtr)[:total]
	binary.BigEndian.PutUint16(data[:2], uint16(len(payload)))
	copy(data[2:], payload)
	n, err := w.Write(data)
	if err == nil && n == total {
		pool.Put(bufPtr)
		return nil
	}
	// smux may retain the written slice after an error, timeout, or short write;
	// discard the buffer instead of recycling it.
	if err == nil {
		return io.ErrShortWrite
	}
	return err
}

func ReadDatagram(r io.Reader, buf []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size > MaxDatagram || size > len(buf) {
		return 0, ErrDatagram
	}
	n, err := io.ReadFull(r, buf[:size])
	if size > 0 && errors.Is(err, io.EOF) {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}
