package seed

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestEnsureEmbedded(t *testing.T) {
	// 1. Empty seedData is a no-op.
	emptyDir := filepath.Join(t.TempDir(), "empty")
	if err := EnsureEmbedded(emptyDir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(emptyDir); !os.IsNotExist(err) {
		t.Fatal("directory created for empty embedded seed")
	}

	// 2. Clean stateDir creates tailscaled.state and seed.sha256 with strict perms.
	stateDir := filepath.Join(t.TempDir(), "ClientState")
	seedA := []byte(`{"node":"seed-A"}`)
	if err := EnsureEmbedded(stateDir, seedA); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(stateDir, StateName)
	marker := filepath.Join(stateDir, MarkerName)
	sumA := sha256.Sum256(seedA)
	wantMarkerA := hex.EncodeToString(sumA[:])

	if got, err := os.ReadFile(dst); err != nil || string(got) != string(seedA) {
		t.Fatalf("clean state = (%q, %v), want %q", got, err, seedA)
	}
	if got, err := os.ReadFile(marker); err != nil || strings.TrimSpace(string(got)) != wantMarkerA {
		t.Fatalf("clean marker = (%q, %v), want %q", got, err, wantMarkerA)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("state perm = %v, %v", fi.Mode().Perm(), err)
		}
		if mi, err := os.Stat(marker); err != nil || mi.Mode().Perm() != 0o600 {
			t.Fatalf("marker perm = %v, %v", mi.Mode().Perm(), err)
		}
		if di, err := os.Stat(stateDir); err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %v, %v", di.Mode().Perm(), err)
		}
	}

	// 3. Existing foreign tailscaled.state without seed.sha256 is overwritten.
	foreignDir := t.TempDir()
	foreignDst := filepath.Join(foreignDir, StateName)
	if err := os.WriteFile(foreignDst, []byte(`{"foreign":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmbedded(foreignDir, seedA); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(foreignDst); string(got) != string(seedA) {
		t.Fatalf("foreign state not replaced: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(foreignDir, MarkerName)); strings.TrimSpace(string(got)) != wantMarkerA {
		t.Fatalf("marker missing after foreign replace: %q", got)
	}

	// 4. Subsequent run with matching marker preserves live tailscaled.state updates.
	if err := os.WriteFile(dst, []byte(`{"node":"live-updated"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmbedded(stateDir, seedA); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != `{"node":"live-updated"}` {
		t.Fatalf("live state overwritten despite matching marker: %q", got)
	}

	// 5. Changing embedded seed replaces tailscaled.state and updates seed.sha256.
	seedB := []byte(`{"node":"seed-B"}`)
	if err := EnsureEmbedded(stateDir, seedB); err != nil {
		t.Fatal(err)
	}
	sumB := sha256.Sum256(seedB)
	wantMarkerB := hex.EncodeToString(sumB[:])
	if got, _ := os.ReadFile(dst); string(got) != string(seedB) {
		t.Fatalf("updated seed not written: %q", got)
	}
	if got, _ := os.ReadFile(marker); strings.TrimSpace(string(got)) != wantMarkerB {
		t.Fatalf("marker not updated = %q, want %q", got, wantMarkerB)
	}
}
