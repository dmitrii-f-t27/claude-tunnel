//go:build !windows

package sysconf

// ApplyEnvProxy is a no-op outside Windows; macOS desktop Antigravity reads
// User/settings.json and system PAC.
func ApplyEnvProxy(proxyURL, backupDir string) error {
	_ = proxyURL
	_ = backupDir
	return nil
}

// RestoreEnvProxy is a no-op outside Windows.
func RestoreEnvProxy(backupDir string) error {
	_ = backupDir
	return nil
}
