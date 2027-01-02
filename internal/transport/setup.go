package transport

import "time"

type SetupStage string

const (
	SetupPool    SetupStage = "pool"
	SetupOpen    SetupStage = "open"
	SetupRequest SetupStage = "request"
	SetupStatus  SetupStage = "status"
	SetupReady   SetupStage = "ready"
)

type RetryReason string

const (
	RetryQueue  RetryReason = "queue"
	RetryClosed RetryReason = "closed"
)

// StreamSetup describes only the local establishment path. Durations
// accumulate across attempts. Status includes network transit and the
// server's work, which cannot be separated by the client.
type StreamSetup struct {
	SessionID         uint32        `json:"session_id"`
	Attempts          int           `json:"attempts"`
	Stage             SetupStage    `json:"stage"`
	Retry             RetryReason   `json:"retry,omitempty"`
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
	case "", SetupPool, SetupOpen, SetupRequest, SetupStatus, SetupReady:
	default:
		s.Stage = "unknown"
	}
	switch s.Retry {
	case "", RetryQueue, RetryClosed:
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

func (s *setupClock) enter(stage SetupStage) {
	now := time.Now()
	elapsed := now.Sub(s.since)
	if elapsed < 0 {
		elapsed = 0
	}
	switch s.Stage {
	case SetupPool:
		s.PoolWait += elapsed
	case SetupOpen:
		s.Open += elapsed
	case SetupRequest:
		s.Request += elapsed
	case SetupStatus:
		s.Status += elapsed
	}
	s.since = now
	s.Stage = stage
}
