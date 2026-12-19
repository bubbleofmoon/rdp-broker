package transport

import (
	"errors"
	"time"
)

// StreamIdle is the maximum interval without application data in either
// direction. Keep an omitted setting distinct from an explicit opt-out.
type StreamIdle string

const DefaultStreamIdle StreamIdle = "30m"

func (v StreamIdle) String() string {
	if v == "" {
		return string(DefaultStreamIdle)
	}
	return string(v)
}

func (v StreamIdle) Duration() (time.Duration, error) {
	d, err := time.ParseDuration(v.String())
	if err != nil || d < 0 || len(v) > 32 {
		return 0, errors.New("use a non-negative stream idle timeout such as 30m, 2h or 0")
	}
	return d, nil
}

func (v *StreamIdle) Set(raw string) error {
	if raw == "" {
		return errors.New("missing stream idle timeout")
	}
	if _, err := StreamIdle(raw).Duration(); err != nil {
		return err
	}
	*v = StreamIdle(raw)
	return nil
}
