// Package seed copies the pre-authorized tsnet state into the state dir on
// first run.
package seed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"claude-tunnel/internal/rules"
)

// StateName is the tsnet state file name inside the state dir.
const StateName = "tailscaled.state"

// MarkerName records the SHA-256 of the embedded seed written to tailscaled.state.
const MarkerName = "seed.sha256"

func writeAtomic0600(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, "."+name+".tmp-*")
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
	return os.Rename(tmp, filepath.Join(dir, name))
}

// EnsureEmbedded writes seedData into stateDir/tailscaled.state when the state
// file is missing or its seed.sha256 marker does not match seedData's SHA-256.
// Existing state whose marker matches is preserved across runs.
func EnsureEmbedded(stateDir string, seedData []byte) error {
	if len(seedData) == 0 {
		return nil
	}
	sum := sha256.Sum256(seedData)
	wantSum := hex.EncodeToString(sum[:])

	dst := filepath.Join(stateDir, StateName)
	_, err := os.Lstat(dst)
	stateExists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	markerBytes, merr := os.ReadFile(filepath.Join(stateDir, MarkerName))
	markerMatches := merr == nil && strings.TrimSpace(string(markerBytes)) == wantSum

	if !rules.ClientSeedReplace(stateExists, markerMatches) {
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic0600(stateDir, StateName, seedData); err != nil {
		return err
	}
	return writeAtomic0600(stateDir, MarkerName, []byte(wantSum+"\n"))
}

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
