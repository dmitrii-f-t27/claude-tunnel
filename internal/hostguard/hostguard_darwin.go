//go:build !windows

package hostguard

import "os/exec"

// RunIoreg runs the real read-only ioreg command.
func RunIoreg() ([]byte, error) {
	return exec.Command(IoregArgs[0], IoregArgs[1:]...).Output()
}
