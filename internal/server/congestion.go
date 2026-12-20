package server

import (
	"errors"
	"os"
)

// BBRIssue is safe for remote status and terminal display. Raw kernel
// errors stay in the local service log.
type BBRIssue string

const (
	BBRMissing     BBRIssue = "not_available"
	BBRDenied      BBRIssue = "permission_denied"
	BBRUnsupported BBRIssue = "unsupported"
	BBRSocketError BBRIssue = "socket_error"
)

var errBBRMissing = errors.New("BBR is not available in this network namespace")
var errBBRUnsupported = errors.New("the BBR option is available on Linux only")

func bbrIssue(err error) BBRIssue {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errBBRMissing):
		return BBRMissing
	case errors.Is(err, os.ErrPermission):
		return BBRDenied
	case errors.Is(err, errBBRUnsupported):
		return BBRUnsupported
	default:
		return BBRSocketError
	}
}

// BBRPreflight checks this process only. The service checks again under
// its own account and in its own network namespace.
func BBRPreflight() BBRIssue { return bbrIssue(checkBBR()) }

func (s *Server) checkCongestion(err error) {
	if err == nil {
		return
	}
	reason := bbrIssue(err)
	if s.bbrFailure.CompareAndSwap(nil, &reason) {
		s.slog.Warn("BBR unavailable, keeping system TCP settings", "reason", string(reason), "err", err)
	}
}
