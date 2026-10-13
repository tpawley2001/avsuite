//go:build !windows

package main

import (
	"errors"
	"time"
)

type svcCondition int

const (
	svcMissing svcCondition = iota
	svcHealthy
	svcMarkedForDeletion
)

var errNoSCM = errors.New("service management is only supported on Windows")

func serviceState(string) (svcCondition, error) { return 0, errNoSCM }
func ensureAutoStart(string) error              { return errNoSCM }
func waitDeleted(string, time.Duration) error   { return errNoSCM }
