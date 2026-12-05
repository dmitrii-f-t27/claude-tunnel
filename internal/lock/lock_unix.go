//go:build !windows

// Package lock gives one running instance per state dir: an exclusive
// flock on a lock file inside the dir. The kernel drops the lock when the
// process exits, also after a crash.
package lock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// FileName is the lock file inside the state dir.
const FileName = "claude-tunnel.lock"

// ErrBusy means another instance holds the lock.
var ErrBusy = errors.New("another Claude Tunnel instance uses this state dir")

// Lock is a held lock.
type Lock struct {
	f *os.File
}

// Acquire creates dir (mode 0700) if needed and takes the exclusive lock
// without waiting. It returns ErrBusy when another holder exists.
func Acquire(dir string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w (%s)", ErrBusy, dir)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &Lock{f: f}, nil
}

// Release drops the lock. It is safe to call more than once.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
