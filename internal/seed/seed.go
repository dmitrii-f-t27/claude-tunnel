// Package seed copies the pre-authorized tsnet state into the state dir on
// first run.
package seed

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// StateName is the tsnet state file name inside the state dir.
const StateName = "tailscaled.state"

// EnsureState copies seedFile to stateDir/tailscaled.state when that file
// is missing and the seed exists. The dir is created with mode 0700 and
// the file with mode 0600. Existing state is never overwritten. A missing
// seed is not an error.
func EnsureState(stateDir, seedFile string) error {
	dst := filepath.Join(stateDir, StateName)
	if _, err := os.Lstat(dst); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	data, err := os.ReadFile(seedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(stateDir, "."+StateName+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return nil
	}
	return os.Rename(tmp, dst)
}
