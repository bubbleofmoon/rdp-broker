package autostart

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

type taskStatus string

const (
	taskMissing  taskStatus = "missing"
	taskDisabled taskStatus = "1"
	taskReady    taskStatus = "3"
	taskRunning  taskStatus = "4"

	maxTaskXMLBytes = 256 << 10
)

var (
	errTaskNotFound           = errors.New("task not found")
	errSchedulerUnavailable   = errors.New("could not read the Windows login task, check Task Scheduler")
	errTaskFingerprintChanged = errors.New("login task changed, reopen the dashboard to review it")
	errTaskStateChanging      = errors.New("login task state is changing, reopen the dashboard")
)

type taskScheduler interface {
	QueryXML(ctx context.Context, name string) (xmlText string, exists bool, err error)
	QueryState(ctx context.Context, name string) (taskStatus, error)
	RunChecked(ctx context.Context, name, expectedFingerprint string) error
	DeleteChecked(ctx context.Context, name, expectedFingerprint string) error
	Run(ctx context.Context, name string) error
	CreateXML(ctx context.Context, name, xmlPath string) error
}

func normalizeTaskXML(raw string) string {
	return strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
}

func taskXMLFingerprint(raw string) string {
	sum := sha256.Sum256([]byte(normalizeTaskXML(raw)))
	return hex.EncodeToString(sum[:])
}

type runnerTaskScheduler struct {
	runner      CommandRunner
	schtasksCmd string

	mu                   sync.Mutex
	lastQueryName        string
	lastQueryFingerprint string
}

func newRunnerTaskScheduler(runner CommandRunner, schtasksCmd string) *runnerTaskScheduler {
	if runner == nil {
		runner = execCommandRunner{}
	}
	if strings.TrimSpace(schtasksCmd) == "" {
		schtasksCmd = "schtasks.exe"
	}
	return &runnerTaskScheduler{
		runner:      runner,
		schtasksCmd: schtasksCmd,
	}
}

func (s *runnerTaskScheduler) QueryXML(ctx context.Context, name string) (string, bool, error) {
	res := s.runner.Run(ctx, s.schtasksCmd, "/Query", "/TN", name, "/XML")
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if errors.Is(res.Err, exec.ErrNotFound) {
		return "", false, formatCmdErr("schtasks /Query", res)
	}
	decoded := decodeSchtasksOutput(res.Output)
	if res.Err != nil || res.ExitCode != 0 {
		if isSchtasksNotFound(decoded) {
			s.clearLastQuery(name)
			return "", false, nil
		}
		return "", false, formatCmdErr("schtasks /Query", res)
	}
	if len(decoded) > maxTaskXMLBytes {
		return "", false, errors.New("oversized login task")
	}
	normalized := normalizeTaskXML(decoded)
	if len(normalized) > maxTaskXMLBytes {
		return "", false, errors.New("oversized login task")
	}
	s.recordLastQuery(name, taskXMLFingerprint(normalized))
	return normalized, true, nil
}

func (s *runnerTaskScheduler) QueryState(ctx context.Context, name string) (taskStatus, error) {
	res := s.runner.Run(ctx, s.schtasksCmd, "/Query", "/TN", name, "/FO", "CSV", "/NH")
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if errors.Is(res.Err, exec.ErrNotFound) {
		return "", formatCmdErr("schtasks /Query", res)
	}
	decoded := decodeSchtasksOutput(res.Output)
	if res.Err != nil || res.ExitCode != 0 {
		if isSchtasksNotFound(decoded) {
			return taskMissing, nil
		}
		return "", fmt.Errorf("%w: %v", errSchedulerUnavailable, formatCmdErr("schtasks /Query", res))
	}
	return parseRunnerTaskState(decoded)
}

func parseRunnerTaskState(raw string) (taskStatus, error) {
	trimmed := normalizeTaskXML(raw)
	if trimmed == "" {
		return "", errTaskStateChanging
	}
	switch taskStatus(trimmed) {
	case taskDisabled, taskReady, taskRunning:
		return taskStatus(trimmed), nil
	}
	r := csv.NewReader(strings.NewReader(trimmed))
	r.FieldsPerRecord = -1
	rec, err := r.Read()
	if err != nil || len(rec) < 3 {
		return "", errTaskStateChanging
	}
	switch strings.ToLower(strings.TrimSpace(rec[2])) {
	case "disabled", "1":
		return taskDisabled, nil
	case "ready", "3":
		return taskReady, nil
	case "running", "4":
		return taskRunning, nil
	default:
		return "", errTaskStateChanging
	}
}

func (s *runnerTaskScheduler) RunChecked(ctx context.Context, name, expectedFingerprint string) error {
	if expectedFingerprint == "" {
		return errTaskFingerprintChanged
	}
	xmlText, exists, err := s.QueryXML(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		return errTaskNotFound
	}
	if taskXMLFingerprint(xmlText) != expectedFingerprint {
		return errTaskFingerprintChanged
	}
	return s.Run(ctx, name)
}

func (s *runnerTaskScheduler) DeleteChecked(ctx context.Context, name, expectedFingerprint string) error {
	if expectedFingerprint == "" {
		return errTaskFingerprintChanged
	}
	s.mu.Lock()
	lastName := s.lastQueryName
	lastFP := s.lastQueryFingerprint
	s.mu.Unlock()
	if lastName == name && lastFP != "" && lastFP != expectedFingerprint {
		return errTaskFingerprintChanged
	}
	res := s.runner.Run(ctx, s.schtasksCmd, "/Delete", "/TN", name, "/F")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if res.Err != nil || res.ExitCode != 0 {
		decoded := decodeSchtasksOutput(res.Output)
		if isSchtasksNotFound(decoded) {
			s.clearLastQuery(name)
			return errTaskNotFound
		}
		return formatCmdErr("schtasks /Delete", res)
	}
	s.clearLastQuery(name)
	return nil
}

func (s *runnerTaskScheduler) Run(ctx context.Context, name string) error {
	res := s.runner.Run(ctx, s.schtasksCmd, "/Run", "/TN", name)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("schtasks /Run", res)
	}
	return nil
}

func (s *runnerTaskScheduler) CreateXML(ctx context.Context, name, xmlPath string) error {
	res := s.runner.Run(ctx, s.schtasksCmd, "/Create", "/TN", name, "/XML", xmlPath, "/F")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("schtasks /Create", res)
	}
	s.clearLastQuery(name)
	return nil
}

func (s *runnerTaskScheduler) recordLastQuery(name, fp string) {
	s.mu.Lock()
	s.lastQueryName = name
	s.lastQueryFingerprint = fp
	s.mu.Unlock()
}

func (s *runnerTaskScheduler) clearLastQuery(name string) {
	s.mu.Lock()
	if s.lastQueryName == name {
		s.lastQueryName = ""
		s.lastQueryFingerprint = ""
	}
	s.mu.Unlock()
}
