package lock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecondLockIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(dir); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Acquire err = %v, want ErrBusy", err)
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	b, err := Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	defer b.Release()

	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, %v", fi.Mode().Perm(), err)
	}
	if a.Release() != nil {
		t.Fatal("second Release failed")
	}
}

func TestLocksAreIndependentPerDir(t *testing.T) {
	root := t.TempDir()
	a, err := Acquire(filepath.Join(root, "client"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	b, err := Acquire(filepath.Join(root, "server"))
	if err != nil {
		t.Fatalf("other dir refused: %v", err)
	}
	defer b.Release()
}
