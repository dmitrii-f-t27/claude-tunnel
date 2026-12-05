//go:build windows

package hostguard

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// RunIoreg reads the Windows MachineGuid registry value and returns it in the
// format expected by ParseUUID so hostguard.ID stays cross-platform.
func RunIoreg() ([]byte, error) {
	k, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return nil, err
	}
	defer k.Close()

	guid, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return nil, err
	}
	guid = strings.TrimSpace(guid)
	if guid == "" {
		return nil, errors.New("empty MachineGuid")
	}
	return []byte(fmt.Sprintf(`"IOPlatformUUID" = %q`, guid)), nil
}
