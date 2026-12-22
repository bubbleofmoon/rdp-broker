//go:build ignore

// Disposable emulator fixture. Bind the broker to runner loopback and the
// echo endpoints to synthetic addresses on an isolated network namespace.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

// The emulator can reach only the authenticated broker endpoint on host
// loopback. Both echo addresses exist exclusively in the private namespace.
func join(listener net.Listener, network, address string) {
	for {
		src, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer src.Close()
			dst, err := net.DialTimeout(network, address, 3*time.Second)
			if err != nil {
				return
			}
			defer dst.Close()
			limit := time.Now().Add(5 * time.Minute)
			_ = dst.SetDeadline(limit)
			_ = src.SetDeadline(limit)
			go func() {
				_, _ = io.Copy(dst, src)
				_ = dst.Close()
			}()
			_, _ = io.Copy(src, dst)
		}()
	}
}

func echo(addr string) {
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(10 * time.Second)); _, _ = io.Copy(c, c) }()
		}
	}()
	go func() {
		data := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(data)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(data[:n], peer)
		}
	}()
}
func main() {
	if os.Getenv("GITHUB_ACTIONS") != "true" || len(os.Args) != 3 {
		panic("for disposable CI only")
	}
	socket := filepath.Join(os.Args[1], "peer.sock")
	if os.Args[2] == "host" {
		listener, err := net.Listen("tcp4", "127.0.0.1:26899")
		if err != nil {
			panic(err)
		}
		defer listener.Close()
		join(listener, "unix", socket)
		return
	}
	if os.Args[2] != "isolated" {
		panic("unexpected fixture role")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		panic("an isolated network is required for the emulator fixture")
	}
	echo("198.18.0.88:18899")
	echo("[2001:db8:5::88]:18899")
	key := make([]byte, 32)
	rand.Read(key)
	s, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", PSK: []byte(hex.EncodeToString(key)), AllowPrivate: true, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		panic(err)
	}
	if err = s.Start(); err != nil {
		panic(err)
	}
	defer s.Close()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	go join(listener, "tcp4", s.Addr().String())
	link, err := s.BuildConnectionLink("10.0.2.2:26899")
	if err != nil {
		panic(err)
	}
	if err = os.WriteFile(filepath.Join(os.Args[1], "emulator.link"), []byte(link), 0600); err != nil {
		panic(err)
	}
	fmt.Println("Ephemeral peer ready")
	time.Sleep(12 * time.Minute)
}
