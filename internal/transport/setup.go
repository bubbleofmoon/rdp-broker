package transport

import "time"

// StreamSetup describes only the local establishment path. Durations
// accumulate across attempts. Status includes network transit and the
// server's work, which cannot be separated by the client.
type StreamSetup struct {
	SessionID         uint32        `json:"session_id"`
	Attempts          int           `json:"attempts"`
	Stage             string        `json:"stage"`
	Retry             string        `json:"retry,omitempty"`
	PreviousSessionID uint32        `json:"previous_session_id,omitempty"`
	PoolWait          time.Duration `json:"pool_wait_ns"`
	Open              time.Duration `json:"open_ns"`
	Request           time.Duration `json:"request_ns"`
	Status            time.Duration `json:"status_ns"`
}

// Validated removes unknown labels received from a remote dashboard before
// they can enter a display, diagnostic export or local history.
func (s StreamSetup) Validated() StreamSetup {
	switch s.Stage {
	case "", "pool", "open", "request", "status", "ready":
	default:
		s.Stage = "unknown"
	}
	switch s.Retry {
	case "", "queue", "closed":
	default:
		s.Retry = "unknown"
	}
	return s
}

func (s StreamSetup) Elapsed() time.Duration {
	return s.PoolWait + s.Open + s.Request + s.Status
}

// The caller owns the clock on one goroutine. No timestamps or callbacks
// are shared with the session's independent mux worker.
type setupClock struct {
	StreamSetup
	since time.Time
}

func (s *setupClock) enter(stage string) {
	now := time.Now()
	elapsed := now.Sub(s.since)
	switch s.Stage {
	case "pool":
		s.PoolWait += elapsed
	case "open":
		s.Open += elapsed
	case "request":
		s.Request += elapsed
	case "status":
		s.Status += elapsed
	}
	s.since = now
	s.Stage = stage
}
