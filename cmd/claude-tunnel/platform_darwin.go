//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"claude-tunnel/internal/config"
)

var errUnloadUnderTest = errors.New("server: unloading the launchd job is not allowed under go test")

// unloadServerAgent unloads the server's launchd job, so launchd does not
// start the server again until the next login. launchd sends SIGTERM to
// the job while launchctl runs, so launchctl gets its own process group.
// It refuses under go test.
func unloadServerAgent() error {
	if testing.Testing() {
		return errUnloadUnderTest
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := bootoutArgs(os.Getuid())
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func pbcopy(text string) error {
	cmd := exec.Command("/usr/bin/pbcopy")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

func pbpaste() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/pbpaste").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func macOSVersion() string {
	v, err := syscall.Sysctl("kern.osproductversion")
	if err != nil {
		return ""
	}
	return v
}

func protectionInstalled() bool {
	return exists(config.DaemonPlistFile)
}

func startSleepInhibitor(logger *log.Logger) func() {
	// -i: no idle sleep; -s: no system sleep on AC power.
	caff := exec.Command("/usr/bin/caffeinate", "-is", "-w", strconv.Itoa(os.Getpid()))
	if err := caff.Start(); err != nil {
		logger.Printf("server: caffeinate: %v", err)
		return func() {}
	}
	go caff.Wait()
	return func() {
		if caff.Process != nil {
			_ = caff.Process.Kill()
		}
	}
}
