// Package claudecfg sets and restores env.HTTPS_PROXY in Claude Code's
// settings.json, keeping every other key.
package claudecfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// OrigName is the one-time full backup of settings.json.
	OrigName = "settings.json.orig"
	// RecordName records the HTTPS_PROXY value replaced by Apply.
	RecordName = "claude-env.json"

	envKey   = "env"
	proxyKey = "HTTPS_PROXY"
)

// record describes the state right before Apply last wrote the file.
type record struct {
	ProxyURL    string          `json:"proxy_url"`
	FileExisted bool            `json:"file_existed"`
	EnvExisted  bool            `json:"env_existed"`
	HadPrev     bool            `json:"had_prev"`
	Prev        json.RawMessage `json:"prev,omitempty"`
}

type settings struct {
	top    map[string]json.RawMessage
	env    map[string]json.RawMessage
	hasEnv bool
	mode   fs.FileMode
	exists bool
}

func load(path string) (*settings, error) {
	s := &settings{top: map[string]json.RawMessage{}, env: map[string]json.RawMessage{}, mode: 0o600}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s.exists = true
	s.mode = fi.Mode().Perm()
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%s: empty file", path)
	}
	if err := json.Unmarshal(data, &s.top); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.top == nil {
		return nil, fmt.Errorf("%s: not a JSON object", path)
	}
	if raw, ok := s.top[envKey]; ok {
		s.hasEnv = true
		if err := json.Unmarshal(raw, &s.env); err != nil {
			return nil, fmt.Errorf("%s: env: %w", path, err)
		}
		if s.env == nil {
			return nil, fmt.Errorf("%s: env is not an object", path)
		}
	}
	return s, nil
}

func jsonString(v string) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return json.RawMessage(bytes.TrimSpace(b.Bytes()))
}

func isString(raw json.RawMessage, want string) bool {
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	return v == want
}

func encode(top map[string]json.RawMessage) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(top); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// realPath follows a symlink, so the link itself is kept.
func realPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return path
}

// writeAtomic writes data to path through a temp file and a rename.
func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeNew(path string, data []byte) error {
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

// Apply sets env.HTTPS_PROXY to proxyURL in the settings file at path.
// It keeps every other key, saves the original once to backupDir, and
// records the replaced value. Invalid JSON returns an error and writes
// nothing. A second call with the same value changes nothing.
func Apply(path, proxyURL, backupDir string) error {
	path = realPath(path)
	s, err := load(path)
	if err != nil {
		return err
	}
	prev, hadPrev := s.env[proxyKey]
	if hadPrev && isString(prev, proxyURL) {
		return nil
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	if s.exists {
		orig, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := writeNew(filepath.Join(backupDir, OrigName), orig); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	rec := record{ProxyURL: proxyURL, FileExisted: s.exists, EnvExisted: s.hasEnv, HadPrev: hadPrev}
	if hadPrev {
		rec.Prev = prev
	}
	recData, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(backupDir, RecordName), append(recData, '\n'), 0o600); err != nil {
		return err
	}

	s.env[proxyKey] = jsonString(proxyURL)
	envRaw, err := encodeCompact(s.env)
	if err != nil {
		return err
	}
	s.top[envKey] = envRaw
	out, err := encode(s.top)
	if err != nil {
		return err
	}
	return writeAtomic(path, out, s.mode)
}

func encodeCompact(m map[string]json.RawMessage) (json.RawMessage, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSpace(b.Bytes())), nil
}

// Restore undoes Apply. If env.HTTPS_PROXY still holds the value Apply
// wrote, it puts back the previous value or deletes the key, and deletes
// env if it is empty and was absent before. Other keys are left as they
// are now; the file is never rolled back as a whole. Without a record it
// does nothing.
func Restore(path, backupDir string) error {
	path = realPath(path)
	recPath := filepath.Join(backupDir, RecordName)
	recData, err := os.ReadFile(recPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec record
	if err := json.Unmarshal(recData, &rec); err != nil {
		return fmt.Errorf("%s: %w", recPath, err)
	}
	s, err := load(path)
	if err != nil {
		return err
	}
	cur, ok := s.env[proxyKey]
	if !s.exists || !ok || !isString(cur, rec.ProxyURL) {
		// Not ours any more: leave the file as it is.
		return os.Remove(recPath)
	}
	if rec.HadPrev {
		s.env[proxyKey] = rec.Prev
	} else {
		delete(s.env, proxyKey)
	}
	if len(s.env) == 0 && !rec.EnvExisted {
		delete(s.top, envKey)
	} else {
		envRaw, err := encodeCompact(s.env)
		if err != nil {
			return err
		}
		s.top[envKey] = envRaw
	}
	if !rec.FileExisted && len(s.top) == 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
		return os.Remove(recPath)
	}
	out, err := encode(s.top)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, out, s.mode); err != nil {
		return err
	}
	return os.Remove(recPath)
}

// Configured reports whether env.HTTPS_PROXY in path equals proxyURL.
func Configured(path, proxyURL string) bool {
	s, err := load(realPath(path))
	if err != nil || !s.exists {
		return false
	}
	raw, ok := s.env[proxyKey]
	return ok && isString(raw, proxyURL)
}
