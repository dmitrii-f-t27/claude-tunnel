package clientacl

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestLoadMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)

	st, err := Load(path)
	if err != nil {
		t.Fatalf("missing Load err = %v", err)
	}
	if st.BlockedCount() != 0 || len(st.Snapshot()) != 0 {
		t.Fatalf("missing store not empty: %+v", st.Snapshot())
	}

	if err := os.WriteFile(path, []byte(`{bad json`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = Load(path)
	if err == nil {
		t.Fatal("corrupt JSON returned nil error")
	}
	if st == nil || st.BlockedCount() != 0 {
		t.Fatalf("corrupt fallback store invalid: %+v", st)
	}

	if err := os.WriteFile(path, []byte(`null`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("null JSON returned nil error")
	}
}

func TestBlockDualStackLabelAndPersist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)

	st, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	// Set label with control chars and >40 runes.
	longLabel := "  \x00MacBook\n\t " + strings.Repeat("а", 45)
	if err := st.SetLabel("100.64.0.1", []string{"fd7a:115c:a1e0::1", "100.64.0.1", "fd7a:115c:a1e0::1"}, longLabel); err != nil {
		t.Fatalf("SetLabel: %v", err)
	}
	snap := st.Snapshot()
	e := snap["100.64.0.1"]
	if gotRunes := len([]rune(e.Label)); gotRunes != 40 {
		t.Fatalf("label runes = %d, want 40 (%q)", gotRunes, e.Label)
	}
	if strings.ContainsAny(e.Label, "\x00\n\t") {
		t.Fatalf("label kept control chars: %q", e.Label)
	}
	if !reflect.DeepEqual(e.ExtraIPs, []string{"fd7a:115c:a1e0::1"}) {
		t.Fatalf("ExtraIPs = %v", e.ExtraIPs)
	}
	if st.IsBlocked("100.64.0.1") || st.IsBlocked("fd7a:115c:a1e0::1") {
		t.Fatal("label alone marked peer blocked")
	}

	// Block peer -> blocks both IPv4 (including IPv4-mapped IPv6) and ExtraIPv6, preserves Label.
	if err := st.SetBlocked("100.64.0.1", nil, true); err != nil {
		t.Fatalf("SetBlocked: %v", err)
	}
	if !st.IsBlocked("100.64.0.1") || !st.IsBlocked("::ffff:100.64.0.1") || !st.IsBlocked("fd7a:115c:a1e0::1") {
		t.Fatal("dual-stack blocking failed")
	}
	if st.BlockedCount() != 1 {
		t.Fatalf("BlockedCount = %d, want 1", st.BlockedCount())
	}

	// Block a second peer without label.
	if err := st.SetBlocked("100.64.0.2", []string{"fd7a:115c:a1e0::2"}, true); err != nil {
		t.Fatal(err)
	}
	if st.BlockedCount() != 2 {
		t.Fatalf("BlockedCount = %d, want 2", st.BlockedCount())
	}

	// Verify file permissions and reload round-trip.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.IsBlocked("100.64.0.1") || !reloaded.IsBlocked("fd7a:115c:a1e0::1") ||
		!reloaded.IsBlocked("100.64.0.2") || !reloaded.IsBlocked("fd7a:115c:a1e0::2") {
		t.Fatal("reloaded block state mismatch")
	}
	if reloaded.Snapshot()["100.64.0.1"].Label != e.Label {
		t.Fatalf("reloaded label mismatch: %q", reloaded.Snapshot()["100.64.0.1"].Label)
	}

	// UnblockAll clears blocks, keeps labeled entry, deletes unlabeled entry.
	n, err := reloaded.UnblockAll()
	if err != nil {
		t.Fatalf("UnblockAll: %v", err)
	}
	if n != 2 || reloaded.BlockedCount() != 0 {
		t.Fatalf("UnblockAll count=%d blocked=%d", n, reloaded.BlockedCount())
	}
	if reloaded.IsBlocked("100.64.0.1") || reloaded.IsBlocked("fd7a:115c:a1e0::1") {
		t.Fatal("still blocked after UnblockAll")
	}
	afterSnap := reloaded.Snapshot()
	if _, ok := afterSnap["100.64.0.2"]; ok {
		t.Fatal("unlabeled unblocked entry was not deleted")
	}
	if afterSnap["100.64.0.1"].Label != e.Label {
		t.Fatal("label was lost in UnblockAll")
	}

	// Second UnblockAll is a no-op.
	n2, err := reloaded.UnblockAll()
	if err != nil || n2 != 0 {
		t.Fatalf("second UnblockAll = %d, %v", n2, err)
	}

	// Clearing label on unblocked entry deletes it.
	if err := reloaded.SetLabel("100.64.0.1", nil, "   "); err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Snapshot()) != 0 {
		t.Fatalf("expected empty snapshot, got %+v", reloaded.Snapshot())
	}
}

func TestClientACLRace(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				ip := "100.64.0.1"
				if id%2 == 1 {
					ip = "100.64.0.2"
				}
				_ = st.SetBlocked(ip, []string{"fd7a:115c:a1e0::1"}, i%2 == 0)
				_ = st.IsBlocked(ip)
				_ = st.IsBlocked("fd7a:115c:a1e0::1")
				_ = st.SetLabel(ip, nil, "Laptop")
				_ = st.BlockedCount()
				_ = st.Snapshot()
			}
		}(g)
	}
	wg.Wait()
}
