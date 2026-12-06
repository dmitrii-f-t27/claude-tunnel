//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/sysconf"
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
	return exists(config.DaemonPlistFile) && sysconf.FirewallRulesExist()
}

func evictOldClient(exe string, force bool, logger *log.Logger) {
	if testing.Testing() {
		return
	}
	uid := os.Getuid()
	if !force && os.Getenv("XPC_SERVICE_NAME") != config.ClientAgentLabel {
		if home, err := os.UserHomeDir(); err == nil {
			plistPath := config.AgentPlistPath(home, config.ClientAgentLabel)
			if data, rerr := os.ReadFile(plistPath); rerr == nil && !strings.Contains(string(data), exe) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				cmd := exec.CommandContext(ctx, "/bin/launchctl", "bootout", fmt.Sprintf("gui/%d/%s", uid, config.ClientAgentLabel))
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				_ = cmd.Run()
				cancel()
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-u", strconv.Itoa(uid), "-o", "pid=,command=").Output()
	if err != nil {
		return
	}
	pids := findOldClientPIDsDarwin(string(out), os.Getpid())
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	for _, pid := range pids {
		if logger != nil {
			logger.Printf("client: evicting old pid %d (force=%v)", pid, force)
		}
		_ = syscall.Kill(pid, sig)
	}
}

func cleanupLegacyClientApp(exe, appsDir string, logger *log.Logger) {
	cleanExe := filepath.Clean(exe)
	newPrefix := filepath.Clean(filepath.Join(appsDir, "TernaraTunnel.app")) + string(filepath.Separator)
	if !strings.HasPrefix(cleanExe, newPrefix) {
		return
	}
	legacyApp := filepath.Join(appsDir, "Claude Tunnel.app")
	if !exists(legacyApp) {
		return
	}
	if err := os.RemoveAll(legacyApp); err != nil {
		if logger != nil {
			logger.Printf("client: remove legacy app %s: %v", legacyApp, err)
		}
		return
	}
	if logger != nil {
		logger.Printf("client: removed legacy app %s", legacyApp)
	}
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
