//go:build windows

package main

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type svcCondition int

const (
	svcMissing svcCondition = iota
	svcHealthy
	svcMarkedForDeletion
)

// serviceState tells a missing service from a usable one and from one that
// is marked for deletion. The last kind still answers queries (and may still
// be running) but cannot be reconfigured, and is gone after the next reboot.
func serviceState(name string) (svcCondition, error) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, fmt.Errorf("connecting to the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return svcMissing, nil
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return 0, err
	}
	// Re-applying the current config is a no-op for a healthy service and
	// fails with ERROR_SERVICE_MARKED_FOR_DELETE for a doomed one.
	if err := s.UpdateConfig(cfg); errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return svcMarkedForDeletion, nil
	} else if err != nil {
		return 0, err
	}
	return svcHealthy, nil
}

// ensureAutoStart makes an existing service start at boot and starts it now.
func ensureAutoStart(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if cfg.StartType != mgr.StartAutomatic {
		cfg.StartType = mgr.StartAutomatic
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("setting %s to start automatically: %w", name, err)
		}
	}
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("starting %s: %w", name, err)
	}
	return nil
}

// waitDeleted stops a service that is marked for deletion, which lets the
// service manager finish deleting it, and waits until it is gone.
func waitDeleted(name string, d time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	deadline := time.Now().Add(d)
	stopped := false
	for time.Now().Before(deadline) {
		s, err := m.OpenService(name)
		if err != nil {
			return nil // gone
		}
		if !stopped {
			s.Control(svc.Stop)
			stopped = true
		}
		s.Close()
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("service %s is marked for deletion and did not go away; reboot and run setup again", name)
}
