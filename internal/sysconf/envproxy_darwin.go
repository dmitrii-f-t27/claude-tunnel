//go:build darwin

package sysconf

import "testing"

// ApplyEnvProxy sets HTTPS_PROXY and NO_PROXY in ~/.zshenv (fenced block) and
// the user launchd session environment (launchctl setenv), saving backups
// under p.BackupDir for reversible RestoreEnvProxy.
func ApplyEnvProxy(r Runner, p Paths, proxyURL string) error {
	if _, isReal := r.(execRunner); isReal && testing.Testing() {
		return errUnderTest
	}
	return applyDarwinEnvProxy(r, p, proxyURL)
}

// RestoreEnvProxy reverts ~/.zshenv and launchctl HTTPS_PROXY / NO_PROXY
// saved by ApplyEnvProxy, preserving manual edits.
func RestoreEnvProxy(r Runner, p Paths) error {
	if _, isReal := r.(execRunner); isReal && testing.Testing() {
		return errUnderTest
	}
	return restoreDarwinEnvProxy(r, p)
}
