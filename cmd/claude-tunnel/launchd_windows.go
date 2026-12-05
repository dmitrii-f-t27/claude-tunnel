//go:build windows

package main

import (
	"errors"
	"time"
)

func readOnlyVolume(string) bool { return false }

func externalVolume(string) bool { return false }

type fileID struct {
	dev uint64
	ino uint64
}

func fileIdentity(string) (fileID, bool) { return fileID{}, false }

func exeStale(fileID, bool, fileID, bool) bool { return false }

type launchctlRunner func(args ...string) ([]byte, error)

type launchdJob struct {
	run   launchctlRunner
	uid   int
	label string
	self  int
	sleep func(time.Duration)
}

func realLaunchctl(...string) ([]byte, error) {
	return nil, errors.New("launchd not supported on Windows")
}

func handOver(launchdJob, string, func() error, func(string, ...any)) (bool, error) {
	return false, errors.New("launchd not supported on Windows")
}
