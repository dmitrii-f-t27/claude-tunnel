package claudecfg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const ours = "http://127.0.0.1:17890"

const original = `{
  "model": "opus",
  "permissions": {"allow": ["Bash(ls:*)", "Read"],   "deny": []},
  "html":   "<b>&amp;</b> é é",
  "num": 1.50,
  "nested": {"z": 1, "a": [true, null, {"k": "v"}]},
  "env": {"FOO": "bar", "N": "1"}
}
`

func setup(t *testing.T, content string, mode os.FileMode) (path, backup string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "home", ".claude", "settings.json")
	backup = filepath.Join(dir, "state", "backup")
	if content != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return path, backup
}

func rawMap(t *testing.T, data []byte) map[string]json.RawMessage {
	t.Helper()
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	return m
}

func compact(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func semantic(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestApplyKeepsUnknownKeys(t *testing.T) {
	path, backup := setup(t, original, 0o644)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	before := rawMap(t, []byte(original))
	after := rawMap(t, readFile(t, path))
	for k, v := range before {
		if k == "env" {
			continue
		}
		if compact(t, after[k]) != compact(t, v) {
			t.Errorf("key %s changed: %s -> %s", k, compact(t, v), compact(t, after[k]))
		}
	}
	if len(after) != len(before) {
		t.Errorf("top-level keys %d, want %d", len(after), len(before))
	}
	envBefore := rawMap(t, before["env"])
	envAfter := rawMap(t, after["env"])
	for k, v := range envBefore {
		if compact(t, envAfter[k]) != compact(t, v) {
			t.Errorf("env.%s changed", k)
		}
	}
	if compact(t, envAfter["HTTPS_PROXY"]) != `"`+ours+`"` {
		t.Errorf("HTTPS_PROXY = %s", envAfter["HTTPS_PROXY"])
	}
	if !Configured(path, ours) {
		t.Error("Configured = false after Apply")
	}
	if got := readFile(t, filepath.Join(backup, OrigName)); string(got) != original {
		t.Error(".orig backup differs from the original")
	}
}

func TestApplyIdempotent(t *testing.T) {
	path, backup := setup(t, original, 0o644)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	first := readFile(t, path)
	fi1, _ := os.Stat(path)
	rec1 := readFile(t, filepath.Join(backup, RecordName))
	entries1, _ := os.ReadDir(backup)

	time.Sleep(20 * time.Millisecond)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	fi2, _ := os.Stat(path)
	if !bytes.Equal(first, readFile(t, path)) || !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Error("second Apply rewrote settings.json")
	}
	if !bytes.Equal(rec1, readFile(t, filepath.Join(backup, RecordName))) {
		t.Error("second Apply changed the record")
	}
	entries2, _ := os.ReadDir(backup)
	if len(entries1) != len(entries2) {
		t.Errorf("backup files %d -> %d", len(entries1), len(entries2))
	}
	if got := readFile(t, filepath.Join(backup, OrigName)); string(got) != original {
		t.Error(".orig backup was overwritten")
	}
}

func TestRestoreAfterApply(t *testing.T) {
	path, backup := setup(t, original, 0o644)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(semantic(t, []byte(original)), semantic(t, readFile(t, path))) {
		t.Fatalf("restored JSON differs:\n%s", readFile(t, path))
	}
	if Configured(path, ours) {
		t.Error("still configured after Restore")
	}
	// A second Restore is a no-op.
	before := readFile(t, path)
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, readFile(t, path)) {
		t.Error("second Restore changed the file")
	}
}

func TestRestoreRemovesEnvItAdded(t *testing.T) {
	const noEnv = `{"model": "opus"}`
	path, backup := setup(t, noEnv, 0o600)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawMap(t, readFile(t, path))["env"]; ok {
		t.Fatalf("env left behind: %s", readFile(t, path))
	}
	if !reflect.DeepEqual(semantic(t, []byte(noEnv)), semantic(t, readFile(t, path))) {
		t.Fatalf("restored JSON differs: %s", readFile(t, path))
	}
}

func TestForeignProxySavedAndRestored(t *testing.T) {
	const foreign = `{"env": {"HTTPS_PROXY": "http://corp.example:3128", "X": "y"}}`
	path, backup := setup(t, foreign, 0o600)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	if !Configured(path, ours) {
		t.Fatal("not configured")
	}
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	env := rawMap(t, rawMap(t, readFile(t, path))["env"])
	if compact(t, env["HTTPS_PROXY"]) != `"http://corp.example:3128"` {
		t.Fatalf("HTTPS_PROXY = %s", env["HTTPS_PROXY"])
	}
	if compact(t, env["X"]) != `"y"` {
		t.Fatal("env.X lost")
	}
}

func TestRestoreLeavesValueChangedByUser(t *testing.T) {
	path, backup := setup(t, original, 0o644)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	const user = `{"env": {"HTTPS_PROXY": "http://other:1"}}`
	if err := os.WriteFile(path, []byte(user), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	if string(readFile(t, path)) != user {
		t.Fatal("Restore changed a value that is not ours")
	}
}

func TestInvalidJSONUntouched(t *testing.T) {
	const bad = `{"model": "opus",`
	path, backup := setup(t, bad, 0o644)
	if err := Apply(path, ours, backup); err == nil {
		t.Fatal("Apply accepted invalid JSON")
	}
	if string(readFile(t, path)) != bad {
		t.Fatal("invalid file was changed")
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("backup dir created for invalid JSON")
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("extra files next to settings.json: %v", entries)
	}
}

func TestMissingFile(t *testing.T) {
	path, backup := setup(t, "", 0)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"env": map[string]any{"HTTPS_PROXY": ours}}
	if !reflect.DeepEqual(semantic(t, readFile(t, path)), any(want)) {
		t.Fatalf("created %s", readFile(t, path))
	}
	if _, err := os.Stat(filepath.Join(backup, OrigName)); !os.IsNotExist(err) {
		t.Fatal(".orig written for a missing file")
	}
	if err := Restore(path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file created by Apply not removed: %s", readFile(t, path))
	}
}

func TestModeKept(t *testing.T) {
	path, backup := setup(t, original, 0o640)
	if err := Apply(path, ours, backup); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want 0640", fi.Mode().Perm())
	}
}
