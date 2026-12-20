package winservice

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type handler struct{}

func Run() error { return svc.Run(Name, handler{}) }

func (handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	var conf configuration
	if err := readRecord(configKey, &conf); err != nil {
		return true, 1
	}
	cfg, err := conf.clientConfig()
	if err != nil {
		return true, 2
	}
	cfg.History = history.New(historyStore{}, history.Service)
	cfg.PublishState = func(st adminapi.RuntimeState) error { return writeRecord(stateKey, st) }
	c := client.New(cfg)
	defer c.Close()
	if err := c.Start(); err != nil {
		return true, 3
	}
	defer writeRecord(stateKey, nil)
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	for {
		select {
		case <-c.Done():
			status <- svc.Status{State: svc.StopPending}
			if c.Err() != nil {
				return true, 5
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				return false, 0
			}
		}
	}
}

func openService(access uint32) (*mgr.Service, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		return nil, err
	}
	handle, err := windows.OpenService(manager, name, access|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: Name, Handle: handle}, nil
}

func waitState(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		state, err := s.Query()
		if err != nil {
			return err
		}
		if state.State == want {
			return nil
		}
		if want == svc.Running && state.State == svc.Stopped {
			return fmt.Errorf("Windows service failed to start (code %d), check the local port and saved link", state.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return errors.New("Windows service did not change state in time")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func stop(s *mgr.Service) error {
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitState(s, svc.Stopped)
}

func Stop() error {
	s, err := openService(windows.SERVICE_STOP)
	if err != nil {
		return err
	}
	defer s.Close()
	return stop(s)
}

// Start waits for the actual loopback listeners and protected state, not
// merely acceptance of a start request by the service manager.
func Start() (adminapi.RuntimeState, error) {
	var state adminapi.RuntimeState
	s, err := openService(windows.SERVICE_START)
	if err != nil {
		return state, err
	}
	defer s.Close()
	status, err := s.Query()
	if err != nil {
		return state, err
	}
	if status.State == svc.StopPending {
		if err := waitState(s, svc.Stopped); err != nil {
			return state, err
		}
		status.State = svc.Stopped
	}
	if status.State == svc.Stopped {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return state, err
		}
	}
	if err := waitState(s, svc.Running); err != nil {
		return state, err
	}
	return LiveState()
}

// LiveState never starts the service. Polling a stopped service cannot
// undo an operator's decision to stop it.
func LiveState() (adminapi.RuntimeState, error) {
	var state adminapi.RuntimeState
	s, err := openService(0)
	if err != nil {
		return state, err
	}
	defer s.Close()
	status, err := s.Query()
	if err != nil {
		return state, err
	}
	if status.State == svc.Stopped {
		return state, adminapi.ErrNoRuntimeState
	}
	if err := readRecord(stateKey, &state); err != nil {
		return state, err
	}
	if status.State != svc.Running || int(status.ProcessId) != state.PID || state.Token == "" || state.CertPin == "" || state.AdminScheme != "https" || state.ClientIdentity == "" || adminapi.ValidateLoopbackAdminConfig(state.AdminAddr) != nil {
		return adminapi.RuntimeState{}, errors.New("stale Windows service state")
	}
	return state, nil
}

func Configure(link, listen string, pool int, idle transport.StreamIdle) error {
	cfg := configuration{Link: link, Listen: listen, PoolSize: pool, StreamIdle: idle}
	if _, err := cfg.clientConfig(); err != nil {
		return err
	}
	if !Installed() {
		return errors.New("the installed service belongs to another account")
	}
	var previous configuration
	previousErr := readRecord(configKey, &previous)
	if err := Stop(); err != nil {
		return err
	}
	if err := writeRecord(configKey, cfg); err != nil {
		if previousErr == nil {
			_, _ = Start()
		}
		return err
	}
	_, err := Start()
	if err != nil && previousErr == nil {
		restoreErr := writeRecord(configKey, previous)
		if restoreErr == nil {
			_, restoreErr = Start()
		}
		if restoreErr != nil {
			return fmt.Errorf("start: %w, could not restore previous service: %v", err, restoreErr)
		}
		return fmt.Errorf("previous connection restored: %w", err)
	}
	return err
}
