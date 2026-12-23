package server

import (
	"errors"
	"net"
	"os"
)

// Handoff keeps the TCP backlog open for a successor, but stops accepting
// here. Existing sessions retain their connections and contexts until they
// finish or Close is called. The caller owns the returned file.
func (s *Server) Handoff() (*os.File, error) {
	s.lifecycleMu.Lock()
	ln, ok := s.tcpLn.(*net.TCPListener)
	if !ok || s.draining.Load() {
		s.lifecycleMu.Unlock()
		return nil, errors.New("handoff requires a running TCP listener")
	}
	file, err := ln.File()
	if err != nil {
		s.lifecycleMu.Unlock()
		return nil, err
	}
	s.draining.Store(true)
	admin := s.adminHost
	s.adminHost = nil
	s.lifecycleMu.Unlock()

	// Wait for the sole producer of pending work first. Once the current
	// handshakes have finished, no one in this process needs the replay log.
	// Already established sessions do not hold a pending permit.
	_ = ln.Close()
	<-s.acceptDone
	s.gate.pending.Wait()
	if admin != nil {
		_ = admin.Close()
	}
	s.replay.Close()
	// Publish the current aggregate before the successor begins reading.
	// The draining process continues to merge new deltas until its last close.
	if err := s.traffic.Flush(); err != nil {
		s.slog.Warn("[server] traffic checkpoint failed during handoff")
	}
	go func() {
		s.wg.Wait()
		_ = s.Close()
	}()
	return file, nil
}
