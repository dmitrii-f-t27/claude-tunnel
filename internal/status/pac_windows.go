//go:build windows

package status

import (
	"errors"

	"golang.org/x/sys/windows/registry"

	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// PACStates reads the Windows WinINet AutoConfigURL registry setting.
func PACStates(r sysconf.Runner, pacURL string) ([]ServicePAC, error) {
	_ = r
	var val string
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		v, _, verr := k.GetStringValue("AutoConfigURL")
		if verr == nil {
			val = v
		} else if !errors.Is(verr, registry.ErrNotExist) {
			return nil, verr
		}
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, err
	}

	st := PACNone
	switch rules.ClientPACState(val != "", val == pacURL, val == "") {
	case rules.PACStateOurs:
		st = PACOurs
	case rules.PACStateOther:
		st = PACOther
	}
	return []ServicePAC{{Service: "Windows Internet Settings", State: st}}, nil
}
