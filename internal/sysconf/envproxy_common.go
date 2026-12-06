package sysconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	envProxyBackupName = "win_env_proxy.json"
	hkcuEnvSubkey      = "Environment"
	envHTTPSProxy      = "HTTPS_PROXY"
	envNoProxy         = "NO_PROXY"
	regTypeSZ          = uint32(1)
)

var defaultNoProxyEntries = []string{"localhost", "127.0.0.1", "::1", ".local"}

type winEnvVarBackup struct {
	Had     bool   `json:"had"`
	Val     string `json:"val,omitempty"`
	Type    uint32 `json:"type,omitempty"`
	Managed string `json:"managed"`
}

type winEnvProxyBackup struct {
	HTTPSProxy *winEnvVarBackup `json:"https_proxy,omitempty"`
	NoProxy    *winEnvVarBackup `json:"no_proxy,omitempty"`
}

type envStore interface {
	get(name string) (val string, valType uint32, exists bool, err error)
	set(name, val string, valType uint32) error
	del(name string) error
	broadcast()
}

// mergeNoProxy preserves existing comma-separated NO_PROXY entries and appends
// localhost, 127.0.0.1, ::1, and .local if absent (case-insensitive check).
func mergeNoProxy(existing string) string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		item := strings.TrimSpace(raw)
		if item == "" {
			return
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	for _, part := range strings.Split(existing, ",") {
		add(part)
	}
	for _, req := range defaultNoProxyEntries {
		add(req)
	}
	return strings.Join(out, ",")
}

func loadEnvProxyBackup(backupDir string) (winEnvProxyBackup, bool, error) {
	path := filepath.Join(backupDir, envProxyBackupName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return winEnvProxyBackup{}, false, nil
	}
	if err != nil {
		return winEnvProxyBackup{}, false, err
	}
	var b winEnvProxyBackup
	if err := json.Unmarshal(data, &b); err != nil {
		return winEnvProxyBackup{}, false, fmt.Errorf("sysconf: %s: %w", envProxyBackupName, err)
	}
	return b, true, nil
}

func saveEnvProxyBackup(backupDir string, b winEnvProxyBackup) error {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(backupDir, envProxyBackupName), append(data, '\n'), 0o600)
}

func applyEnvProxyWith(store envStore, proxyURL, backupDir string) error {
	if proxyURL == "" {
		return errors.New("sysconf: empty proxy URL")
	}
	curHTTPS, curHTTPSType, hasHTTPS, err := store.get(envHTTPSProxy)
	if err != nil {
		return err
	}
	curNo, curNoType, hasNo, err := store.get(envNoProxy)
	if err != nil {
		return err
	}
	wantNo := mergeNoProxy(curNo)

	bak, hasBak, err := loadEnvProxyBackup(backupDir)
	if err != nil {
		return err
	}
	if hasBak && bak.HTTPSProxy != nil && bak.NoProxy != nil &&
		hasHTTPS && curHTTPS == proxyURL && hasNo && curNo == wantNo &&
		bak.HTTPSProxy.Managed == proxyURL && bak.NoProxy.Managed == wantNo {
		return nil
	}

	if bak.HTTPSProxy == nil {
		bak.HTTPSProxy = &winEnvVarBackup{Had: hasHTTPS, Val: curHTTPS, Type: curHTTPSType}
	}
	bak.HTTPSProxy.Managed = proxyURL

	if bak.NoProxy == nil {
		bak.NoProxy = &winEnvVarBackup{Had: hasNo, Val: curNo, Type: curNoType}
	}
	bak.NoProxy.Managed = wantNo

	if err := saveEnvProxyBackup(backupDir, bak); err != nil {
		return err
	}

	changed := false
	if !hasHTTPS || curHTTPS != proxyURL {
		if err := store.set(envHTTPSProxy, proxyURL, regTypeSZ); err != nil {
			return err
		}
		changed = true
	}
	if !hasNo || curNo != wantNo {
		if err := store.set(envNoProxy, wantNo, regTypeSZ); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		store.broadcast()
	}
	return nil
}

func restoreEnvVar(store envStore, name string, rec *winEnvVarBackup) (bool, error) {
	if rec == nil {
		return false, nil
	}
	cur, _, hasCur, err := store.get(name)
	if err != nil {
		return false, err
	}
	if !hasCur || cur != rec.Managed {
		return false, nil
	}
	if rec.Had {
		t := rec.Type
		if t == 0 {
			t = regTypeSZ
		}
		if err := store.set(name, rec.Val, t); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := store.del(name); err != nil {
		return false, err
	}
	return true, nil
}

func restoreEnvProxyWith(store envStore, backupDir string) error {
	bak, hasBak, err := loadEnvProxyBackup(backupDir)
	if err != nil {
		return err
	}
	if !hasBak {
		return nil
	}
	c1, err := restoreEnvVar(store, envHTTPSProxy, bak.HTTPSProxy)
	if err != nil {
		return err
	}
	c2, err := restoreEnvVar(store, envNoProxy, bak.NoProxy)
	if err != nil {
		return err
	}
	if c1 || c2 {
		store.broadcast()
	}
	if err := os.Remove(filepath.Join(backupDir, envProxyBackupName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
