//go:build !darwin && !windows

package sysconf

// ApplyEnvProxy is a no-op outside macOS and Windows.
func ApplyEnvProxy(r Runner, p Paths, proxyURL string) error {
	_ = r
	_ = proxyURL
	if p.ServerStateDir != "" && exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	return nil
}

// RestoreEnvProxy is a no-op outside macOS and Windows.
func RestoreEnvProxy(r Runner, p Paths) error {
	_ = r
	if p.ServerStateDir != "" && exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	return nil
}
