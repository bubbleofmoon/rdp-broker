//go:build ignore

// Test helper for two private QEMU networks. It only accepts the fixed,
// isolated endpoint and reports the source observed by an echo server.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const dest = "198.19.0.80:8080"

func main() {
	if len(os.Args) != 2 {
		panic("need a fixture role")
	}
	switch os.Args[1] {
	case "hold":
		l, err := net.Listen("tcp4", "127.0.0.1:13986")
		must(err)
		for {
			conn, err := l.Accept()
			must(err)
			conn.Close()
		}
	case "echo":
		tcp, err := net.Listen("tcp4", dest)
		must(err)
		udp, err := net.ListenPacket("udp4", dest)
		must(err)
		go func() {
			for {
				c, err := tcp.Accept()
				must(err)
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					var buf [4]byte
					if _, err := io.ReadFull(c, buf[:]); err == nil && string(buf[:]) == "ping" {
						_, _ = io.WriteString(c, reply(c.RemoteAddr()))
					}
				}()
			}
		}()
		for {
			var buf [16]byte
			n, from, err := udp.ReadFrom(buf[:])
			must(err)
			if string(buf[:n]) == "ping" {
				_, _ = udp.WriteTo([]byte(reply(from)), from)
			}
		}
	case "check":
		ok := true
		for _, kind := range []string{"tcp4", "udp4"} {
			got, err := probe(kind)
			if err != nil {
				fmt.Println(kind, "unavailable")
				ok = false
				continue
			}
			fmt.Println(kind, got)
		}
		if !ok {
			os.Exit(1)
		}
	default:
		panic("unexpected fixture role")
	}
}
func probe(kind string) (string, error) {
	c, err := net.DialTimeout(kind, dest, 9*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(9 * time.Second))
	if _, err = c.Write([]byte("ping")); err != nil {
		return "", err
	}
	data := make([]byte, 128)
	if kind == "tcp4" {
		received, err := io.ReadAll(io.LimitReader(c, int64(len(data))))
		return strings.TrimSpace(string(received)), err
	}
	n, err := c.Read(data)
	return strings.TrimSpace(string(data[:n])), err
}
func reply(addr net.Addr) string {
	h, _, _ := net.SplitHostPort(addr.String())
	return "observed=" + h + "\n"
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
