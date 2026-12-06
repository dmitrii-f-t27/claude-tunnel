package sysconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"claude-tunnel/internal/config"
)

const (
	envProxyBackupName = "win_env_proxy.json"
	hkcuEnvSubkey      = "Environment"
	envHTTPSProxy      = "HTTPS_PROXY"
	envNoProxy         = "NO_PROXY"
	regTypeSZ          = uint32(1)

	darwinEnvProxyBackupName = "darwin_env_proxy.json"
	darwinZshEnvOrigName     = "zshenv.orig"
	zshenvFenceBegin         = "# >>> TernaraTunnel proxy >>>"
	zshenvFenceEnd           = "# <<< TernaraTunnel proxy <<<"
	launchctlBin             = "/bin/launchctl"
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

type darwinEnvVarBackup struct {
	Had     bool   `json:"had"`
	Val     string `json:"val,omitempty"`
	Managed string `json:"managed"`
}

type darwinEnvProxyBackup struct {
	FileExisted bool                `json:"file_existed"`
	AddedBlank  bool                `json:"added_blank,omitempty"`
	ProxyURL    string              `json:"proxy_url"`
	HTTPSProxy  *darwinEnvVarBackup `json:"https_proxy,omitempty"`
	NoProxy     *darwinEnvVarBackup `json:"no_proxy,omitempty"`
}

func checkEnvProxySafety(p Paths, requireZshEnv bool) error {
	if !testing.Testing() && p.ServerStateDir == "" {
		return errors.New("sysconf: ServerStateDir is required")
	}
	if p.ServerStateDir != "" && exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	if testing.Testing() {
		if realHome, err := os.UserHomeDir(); err == nil && realHome != "" {
			if (p.ZshEnv != "" && filepath.Clean(p.ZshEnv) == filepath.Clean(filepath.Join(realHome, ".zshenv"))) ||
				(p.BackupDir != "" && filepath.Clean(p.BackupDir) == filepath.Clean(filepath.Join(config.ClientStateDir(realHome), "backup"))) {
				return errUnderTest
			}
		}
	}
	if p.BackupDir == "" || !filepath.IsAbs(p.BackupDir) {
		return fmt.Errorf("sysconf: path BackupDir is not absolute: %q", p.BackupDir)
	}
	if requireZshEnv {
		if p.ZshEnv == "" || !filepath.IsAbs(p.ZshEnv) {
			return fmt.Errorf("sysconf: path ZshEnv is not absolute: %q", p.ZshEnv)
		}
	} else if p.ZshEnv != "" && !filepath.IsAbs(p.ZshEnv) {
		return fmt.Errorf("sysconf: path ZshEnv is not absolute: %q", p.ZshEnv)
	}
	return nil
}

func resolveZshEnvPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	if link, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(path), link)
		}
		if dir, err := filepath.EvalSymlinks(filepath.Dir(link)); err == nil {
			return filepath.Join(dir, filepath.Base(link))
		}
		return link
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}

func splitEnvLines(data []byte) (lines []string, trailingNL bool, crlf bool) {
	if len(data) == 0 {
		return nil, false, false
	}
	crlf = bytes.Contains(data, []byte("\r\n"))
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.HasSuffix(s, "\n") {
		trailingNL = true
		s = s[:len(s)-1]
	}
	if s == "" && !trailingNL {
		return nil, false, crlf
	}
	return strings.Split(s, "\n"), trailingNL, crlf
}

func joinEnvLines(lines []string, trailingNL, crlf bool) []byte {
	sep := "\n"
	if crlf {
		sep = "\r\n"
	}
	var b strings.Builder
	for i, l := range lines {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(l)
	}
	if trailingNL && len(lines) > 0 {
		b.WriteString(sep)
	}
	return []byte(b.String())
}

func allEnvLinesBlank(lines []string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			return false
		}
	}
	return true
}

func linesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func findZshEnvFence(lines []string) (start, end int, found bool, err error) {
	start, end = -1, -1
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case zshenvFenceBegin:
			if start >= 0 {
				return -1, -1, false, errors.New("sysconf: duplicate TernaraTunnel proxy begin marker in zshenv")
			}
			start = i
		case zshenvFenceEnd:
			if end >= 0 {
				return -1, -1, false, errors.New("sysconf: duplicate TernaraTunnel proxy end marker in zshenv")
			}
			end = i
		}
	}
	if start < 0 && end < 0 {
		return -1, -1, false, nil
	}
	if start < 0 || end < 0 || end <= start {
		return -1, -1, false, errors.New("sysconf: malformed TernaraTunnel proxy marker block in zshenv")
	}
	return start, end, true, nil
}

func parseLiteralZshEnvVar(line, varName string) (string, bool) {
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	rest := trimmed
	if strings.HasPrefix(rest, "export") && len(rest) > len("export") && (rest[len("export")] == ' ' || rest[len("export")] == '\t') {
		rest = strings.TrimLeft(rest[len("export"):], " \t")
	}
	k, v, hasEq := strings.Cut(rest, "=")
	if !hasEq || strings.TrimSpace(k) != varName {
		return "", false
	}
	v = strings.TrimLeft(v, " \t")
	var val string
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		var out strings.Builder
		closed := false
		for i := 1; i < len(v); i++ {
			if q == '"' && v[i] == '\\' && i+1 < len(v) {
				i++
				out.WriteByte(v[i])
				continue
			}
			if v[i] == q {
				closed = true
				break
			}
			out.WriteByte(v[i])
		}
		if !closed {
			return "", false
		}
		val = out.String()
	} else {
		for j := 0; j < len(v); j++ {
			if v[j] == '#' && (j == 0 || v[j-1] == ' ' || v[j-1] == '\t') {
				v = v[:j]
				break
			}
		}
		val = strings.TrimSpace(v)
	}
	if strings.ContainsAny(val, "$`") {
		return "", false
	}
	return val, true
}

func extractZshNoProxyOutsideFence(lines []string, fenceStart, fenceEnd int, fenceFound bool) string {
	var parts []string
	for i, line := range lines {
		if fenceFound && i >= fenceStart && i <= fenceEnd {
			continue
		}
		if val, ok := parseLiteralZshEnvVar(line, envNoProxy); ok && val != "" {
			parts = append(parts, val)
		}
	}
	return strings.Join(parts, ",")
}

func zshDoubleQuoted(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func buildZshEnvFenceBlock(proxyURL, noProxy string) []string {
	return []string{
		zshenvFenceBegin,
		"export " + envHTTPSProxy + "=" + zshDoubleQuoted(proxyURL),
		"export " + envNoProxy + "=" + zshDoubleQuoted(noProxy),
		zshenvFenceEnd,
	}
}

func launchctlGetenv(r Runner, name string) (string, bool, error) {
	out, err := r.Run(launchctlBin, "getenv", name)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && strings.TrimSpace(string(out)) == "" {
			return "", false, nil
		}
		return "", false, err
	}
	val := strings.TrimRight(string(out), "\r\n")
	if val == "" {
		return "", false, nil
	}
	return val, true, nil
}

func loadDarwinEnvProxyBackup(backupDir string) (darwinEnvProxyBackup, bool, error) {
	path := filepath.Join(backupDir, darwinEnvProxyBackupName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return darwinEnvProxyBackup{}, false, nil
	}
	if err != nil {
		return darwinEnvProxyBackup{}, false, err
	}
	var b darwinEnvProxyBackup
	if err := json.Unmarshal(data, &b); err != nil {
		return darwinEnvProxyBackup{}, false, fmt.Errorf("sysconf: %s: %w", darwinEnvProxyBackupName, err)
	}
	return b, true, nil
}

func saveDarwinEnvProxyBackup(backupDir string, b darwinEnvProxyBackup) error {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(backupDir, darwinEnvProxyBackupName), append(data, '\n'), 0o600)
}

func writeNewFile0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func applyDarwinEnvProxy(r Runner, p Paths, proxyURL string) error {
	if proxyURL == "" {
		return errors.New("sysconf: empty proxy URL")
	}
	if r == nil {
		return errors.New("sysconf: nil runner")
	}
	if err := checkEnvProxySafety(p, true); err != nil {
		return err
	}

	curHTTPS, hasHTTPS, err := launchctlGetenv(r, envHTTPSProxy)
	if err != nil {
		return err
	}
	curNo, hasNo, err := launchctlGetenv(r, envNoProxy)
	if err != nil {
		return err
	}

	zshenvPath := resolveZshEnvPath(p.ZshEnv)
	var origData []byte
	var lines []string
	var crlf bool
	fileExisted := false
	mode := fs.FileMode(0o600)

	if data, rerr := os.ReadFile(zshenvPath); rerr == nil {
		fileExisted = true
		origData = data
		fi, serr := os.Stat(zshenvPath)
		if serr != nil {
			return serr
		}
		mode = fi.Mode().Perm()
		lines, _, crlf = splitEnvLines(data)
	} else if !errors.Is(rerr, fs.ErrNotExist) {
		return rerr
	}

	fenceStart, fenceEnd, fenceFound, err := findZshEnvFence(lines)
	if err != nil {
		return err
	}

	bak, hasBak, err := loadDarwinEnvProxyBackup(p.BackupDir)
	if err != nil {
		return err
	}
	if !hasBak {
		bak.FileExisted = fileExisted
	}
	if bak.HTTPSProxy == nil {
		if hasHTTPS && curHTTPS == proxyURL {
			bak.HTTPSProxy = &darwinEnvVarBackup{Had: false}
		} else {
			bak.HTTPSProxy = &darwinEnvVarBackup{Had: hasHTTPS, Val: curHTTPS}
		}
	}
	if bak.NoProxy == nil {
		if hasHTTPS && curHTTPS == proxyURL && curNo == "localhost,127.0.0.1,::1,.local" {
			bak.NoProxy = &darwinEnvVarBackup{Had: false}
		} else {
			bak.NoProxy = &darwinEnvVarBackup{Had: hasNo, Val: curNo}
		}
	}

	var baseParts []string
	if bak.NoProxy.Val != "" {
		baseParts = append(baseParts, bak.NoProxy.Val)
	}
	if zshNo := extractZshNoProxyOutsideFence(lines, fenceStart, fenceEnd, fenceFound); zshNo != "" {
		baseParts = append(baseParts, zshNo)
	}
	wantNo := mergeNoProxy(strings.Join(baseParts, ","))
	wantBlock := buildZshEnvFenceBlock(proxyURL, wantNo)

	blockMatches := fenceFound && fenceEnd-fenceStart+1 == len(wantBlock) &&
		linesEqual(lines[fenceStart:fenceEnd+1], wantBlock)
	if hasBak && blockMatches &&
		hasHTTPS && curHTTPS == proxyURL &&
		hasNo && curNo == wantNo &&
		bak.HTTPSProxy.Managed == proxyURL &&
		bak.NoProxy.Managed == wantNo {
		return nil
	}

	needWriteZshEnv := !blockMatches
	var newLines []string
	if fenceFound {
		if needWriteZshEnv {
			newLines = make([]string, 0, len(lines)-(fenceEnd-fenceStart+1)+len(wantBlock))
			newLines = append(newLines, lines[:fenceStart]...)
			newLines = append(newLines, wantBlock...)
			newLines = append(newLines, lines[fenceEnd+1:]...)
		}
	} else {
		newLines = make([]string, 0, len(lines)+len(wantBlock)+1)
		newLines = append(newLines, lines...)
		if len(newLines) > 0 && strings.TrimSpace(newLines[len(newLines)-1]) != "" {
			bak.AddedBlank = true
			newLines = append(newLines, "")
		}
		newLines = append(newLines, wantBlock...)
	}

	if err := os.MkdirAll(p.BackupDir, 0o700); err != nil {
		return err
	}
	if fileExisted && !fenceFound {
		if err := writeNewFile0600(filepath.Join(p.BackupDir, darwinZshEnvOrigName), origData); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	bak.ProxyURL = proxyURL
	bak.HTTPSProxy.Managed = proxyURL
	bak.NoProxy.Managed = wantNo
	if err := saveDarwinEnvProxyBackup(p.BackupDir, bak); err != nil {
		return err
	}

	if needWriteZshEnv {
		if err := writeFile(zshenvPath, joinEnvLines(newLines, true, crlf), mode); err != nil {
			return err
		}
	}
	if !hasHTTPS || curHTTPS != proxyURL {
		if _, err := r.Run(launchctlBin, "setenv", envHTTPSProxy, proxyURL); err != nil {
			return err
		}
	}
	if !hasNo || curNo != wantNo {
		if _, err := r.Run(launchctlBin, "setenv", envNoProxy, wantNo); err != nil {
			return err
		}
	}
	return nil
}

func restoreDarwinEnvVar(r Runner, name string, rec *darwinEnvVarBackup) error {
	if rec == nil {
		return nil
	}
	cur, hasCur, err := launchctlGetenv(r, name)
	if err != nil {
		return err
	}
	if !hasCur || cur != rec.Managed {
		return nil
	}
	if rec.Had {
		_, err := r.Run(launchctlBin, "setenv", name, rec.Val)
		return err
	}
	_, err = r.Run(launchctlBin, "unsetenv", name)
	return err
}

func restoreDarwinEnvProxy(r Runner, p Paths) error {
	if err := checkEnvProxySafety(p, false); err != nil {
		return err
	}
	bak, hasBak, err := loadDarwinEnvProxyBackup(p.BackupDir)
	if err != nil {
		return err
	}
	if !hasBak {
		if p.ZshEnv == "" {
			return nil
		}
		zshenvPath := resolveZshEnvPath(p.ZshEnv)
		data, rerr := os.ReadFile(zshenvPath)
		if errors.Is(rerr, fs.ErrNotExist) {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		fi, serr := os.Stat(zshenvPath)
		if serr != nil {
			return serr
		}
		lines, trailingNL, crlf := splitEnvLines(data)
		fenceStart, fenceEnd, fenceFound, ferr := findZshEnvFence(lines)
		if ferr != nil {
			return ferr
		}
		if !fenceFound {
			return nil
		}
		remaining := make([]string, 0, len(lines)-(fenceEnd-fenceStart+1))
		remaining = append(remaining, lines[:fenceStart]...)
		remaining = append(remaining, lines[fenceEnd+1:]...)
		return writeFile(zshenvPath, joinEnvLines(remaining, trailingNL, crlf), fi.Mode().Perm())
	}

	if r == nil {
		return errors.New("sysconf: nil runner")
	}
	if p.ZshEnv != "" {
		zshenvPath := resolveZshEnvPath(p.ZshEnv)
		data, rerr := os.ReadFile(zshenvPath)
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return rerr
		}
		if rerr == nil {
			fi, serr := os.Stat(zshenvPath)
			if serr != nil {
				return serr
			}
			lines, trailingNL, crlf := splitEnvLines(data)
			fenceStart, fenceEnd, fenceFound, ferr := findZshEnvFence(lines)
			if ferr != nil {
				return ferr
			}
			if fenceFound {
				start := fenceStart
				if bak.AddedBlank && start > 0 && strings.TrimSpace(lines[start-1]) == "" {
					start--
				}
				remaining := make([]string, 0, len(lines)-(fenceEnd-start+1))
				remaining = append(remaining, lines[:start]...)
				remaining = append(remaining, lines[fenceEnd+1:]...)
				if !bak.FileExisted && allEnvLinesBlank(remaining) {
					if err := os.Remove(zshenvPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
						return err
					}
				} else {
					if err := writeFile(zshenvPath, joinEnvLines(remaining, trailingNL, crlf), fi.Mode().Perm()); err != nil {
						return err
					}
				}
			}
		}
	}

	if err := restoreDarwinEnvVar(r, envHTTPSProxy, bak.HTTPSProxy); err != nil {
		return err
	}
	if err := restoreDarwinEnvVar(r, envNoProxy, bak.NoProxy); err != nil {
		return err
	}
	for _, f := range []string{
		filepath.Join(p.BackupDir, darwinEnvProxyBackupName),
		filepath.Join(p.BackupDir, darwinZshEnvOrigName),
	} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
