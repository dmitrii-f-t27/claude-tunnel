package seed

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSeed(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "Resources", "seed", StateName)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCopy(t *testing.T) {
	seedFile := writeSeed(t, `{"seeded":true}`)
	stateDir := filepath.Join(t.TempDir(), "Application Support", "ClaudeTunnel")
	if err := EnsureState(stateDir, seedFile); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(stateDir, StateName)
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != `{"seeded":true}` {
		t.Fatalf("state %q, %v", data, err)
	}
	fi, _ := os.Stat(dst)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, want 0600", fi.Mode().Perm())
	}
	di, _ := os.Stat(stateDir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", di.Mode().Perm())
	}
	entries, _ := os.ReadDir(stateDir)
	if len(entries) != 1 {
		t.Fatalf("extra files: %v", entries)
	}
}

func TestNoOverwrite(t *testing.T) {
	seedFile := writeSeed(t, "seed")
	stateDir := t.TempDir()
	dst := filepath.Join(stateDir, StateName)
	if err := os.WriteFile(dst, []byte("live state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureState(stateDir, seedFile); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(dst); string(data) != "live state" {
		t.Fatalf("existing state overwritten: %q", data)
	}
}

func TestNoSeed(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := EnsureState(stateDir, filepath.Join(t.TempDir(), "missing", StateName)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, StateName)); !os.IsNotExist(err) {
		t.Fatal("state file created without a seed")
	}
}
