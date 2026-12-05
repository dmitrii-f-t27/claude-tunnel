//go:build !windows

package procid

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const cmdTimeout = 2 * time.Second

func newPlatformResolverDefaults(r *Resolver) {
	r.runNetstat = execNetstat
	r.runPS = execPS
}

func execNetstat() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-anv", "-p", "tcp").Output()
	return string(out), err
}

func execPS(pid int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	return strings.TrimSpace(string(out)), err
}
