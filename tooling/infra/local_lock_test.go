package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// `infra tunnel` stays up for hours, and nodes-update has to run next to it.
func TestReleaseLocksFreesTheStack(t *testing.T) {
	s := Stack{Name: "oke", Cloud: "oci", Dir: t.TempDir()}
	if err := lockStack(s); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(filepath.Join(s.Dir, lockFile)) // another process's view: its own open file
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		t.Fatal("the lock doesn't lock")
	}
	releaseLocks()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Errorf("still locked after the release: %v", err)
	}
}
