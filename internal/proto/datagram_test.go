package proto_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func TestDatagramFramingBounds(t *testing.T) {
	var stream bytes.Buffer
	packets := [][]byte{nil, {1}, bytes.Repeat([]byte{2}, proto.MaxDatagram), []byte("end")}
	for _, packet := range packets {
		if err := proto.WriteDatagram(&stream, packet); err != nil {
			t.Fatal(err)
		}
	}
	if err := proto.WriteDatagram(&stream, make([]byte, proto.MaxDatagram+1)); !errors.Is(err, proto.ErrDatagram) {
		t.Fatal("oversized packet was accepted")
	}
	b := make([]byte, proto.MaxDatagram)
	for _, want := range packets {
		n, err := proto.ReadDatagram(&stream, b)
		if err != nil || !bytes.Equal(want, b[:n]) {
			t.Fatalf("got %d bytes, %v", n, err)
		}
	}
	if stream.Len() != 0 {
		t.Fatal("trailing data")
	}
	for _, tc := range []struct {
		raw  []byte
		want error
	}{
		{[]byte{255, 255}, proto.ErrDatagram},
		{[]byte{0}, io.ErrUnexpectedEOF},
		{[]byte{0, 2, 4}, io.ErrUnexpectedEOF},
	} {
		if _, err := proto.ReadDatagram(bytes.NewReader(tc.raw), b); !errors.Is(err, tc.want) {
			t.Errorf("partial packet %v", err)
		}
	}
}

func TestSplitSOCKSDatagram(t *testing.T) {
	for _, dst := range []string{"127.0.0.1:3", "[::1]:1", "unit.test:5353"} {
		addr, err := proto.EncodeSOCKS5Addr(dst)
		if err != nil {
			t.Fatal(err)
		}
		wire := append(append([]byte{0, 0, 0}, addr...), 1, 2)
		a, p, err := proto.SplitSOCKSDatagram(wire)
		if err != nil || !bytes.Equal(addr, a) || !bytes.Equal(p, []byte{1, 2}) {
			t.Fatalf("bad packet for %s", dst)
		}
		for i := 0; i < 3+len(addr); i++ {
			if _, _, err := proto.SplitSOCKSDatagram(wire[:i]); err == nil {
				t.Fatalf("accepted truncated address length %d", i)
			}
		}
	}
	for _, wire := range [][]byte{{0, 0, 1, 1, 127, 0, 0, 1, 0, 80}, {0, 0, 0, 1, 127, 0, 0, 1, 0, 0}, {0, 1, 0, 1, 127, 0, 0, 1, 0, 80}, {0, 0, 0, 3, 0, 0, 1}, {0, 0, 0, 3, 1, 10, 0, 1}, {0, 0, 0, 12, 0, 0, 1}} {
		if _, _, err := proto.SplitSOCKSDatagram(wire); !errors.Is(err, proto.ErrDatagram) {
			t.Fatalf("accepted invalid packet: %x", wire)
		}
	}
}

func FuzzSOCKSDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 1, 2})
	f.Add([]byte{0, 0, 0, 3, 1, 'a', 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		raw, payload, err := proto.SplitSOCKSDatagram(b)
		if err != nil {
			return
		}
		if _, err := proto.FormatSOCKS5Addr(raw); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b[3:], append(append([]byte(nil), raw...), payload...)) {
			t.Fatal("wrong datagram split")
		}
	})
}
