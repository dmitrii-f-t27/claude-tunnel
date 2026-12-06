//go:build windows

package sysconf

import (
	"errors"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32EnvDLL            = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeoutW = user32EnvDLL.NewProc("SendMessageTimeoutW")
)

const (
	hwndBroadcast   = 0xffff
	wmSettingChange = 0x001A
	smtoAbortIfHung = 0x0002
)

type hkcuEnvStore struct{}

func (hkcuEnvStore) get(name string) (string, uint32, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, hkcuEnvSubkey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	defer k.Close()

	val, valType, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	return val, valType, true, nil
}

func (hkcuEnvStore) set(name, val string, valType uint32) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, hkcuEnvSubkey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if valType == registry.EXPAND_SZ {
		return k.SetExpandStringValue(name, val)
	}
	return k.SetStringValue(name, val)
}

func (hkcuEnvStore) del(name string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, hkcuEnvSubkey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (hkcuEnvStore) broadcast() {
	p, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(p)),
		smtoAbortIfHung,
		2000,
		0,
	)
	runtime.KeepAlive(p)
}

// ApplyEnvProxy sets HTTPS_PROXY and merges NO_PROXY in HKCU\Environment so
// Antigravity desktop and its language_server helper pick up the local proxy,
// saving prior registry state to p.BackupDir for reversible RestoreEnvProxy.
func ApplyEnvProxy(r Runner, p Paths, proxyURL string) error {
	_ = r
	if testing.Testing() {
		return errUnderTest
	}
	if p.ServerStateDir != "" && exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	return applyEnvProxyWith(hkcuEnvStore{}, proxyURL, p.BackupDir)
}

// RestoreEnvProxy reverts HKCU\Environment HTTPS_PROXY and NO_PROXY saved by
// ApplyEnvProxy when they still match our managed values.
func RestoreEnvProxy(r Runner, p Paths) error {
	_ = r
	if testing.Testing() {
		return errUnderTest
	}
	if p.ServerStateDir != "" && exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	return restoreEnvProxyWith(hkcuEnvStore{}, p.BackupDir)
}
