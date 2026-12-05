//go:build !windows

package status

import (
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
)

// PACStates returns the auto-proxy state of every enabled network
// service. It only reads settings, and keeps no foreign URL.
func PACStates(r sysconf.Runner, pacURL string) ([]ServicePAC, error) {
	out, err := r.Run("/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var states []ServicePAC
	for _, svc := range sysconf.ParseServices(string(out)) {
		out, err := r.Run("/usr/sbin/networksetup", "-getautoproxyurl", svc)
		if err != nil {
			return nil, err
		}
		ap, err := sysconf.ParseAutoProxy(string(out))
		if err != nil {
			return nil, err
		}
		st := PACNone
		switch rules.ClientPACState(ap.Enabled, ap.URL == pacURL, ap.URL == "") {
		case rules.PACStateOurs:
			st = PACOurs
		case rules.PACStateOther:
			st = PACOther
		}
		states = append(states, ServicePAC{Service: svc, State: st})
	}
	return states, nil
}
