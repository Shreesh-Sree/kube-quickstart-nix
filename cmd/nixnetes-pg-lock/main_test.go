//go:build linux

package main

import (
	"path/filepath"
	"testing"
)

func TestOpenCheckedLockRejectsRelativeOrMissing(t *testing.T) {
	if _, err := openCheckedLock("relative/writer.lock"); err == nil {
		t.Fatal("expected error for relative lock path")
	}
	if _, err := openCheckedLock(filepath.Join(t.TempDir(), "missing.lock")); err == nil {
		t.Fatal("expected error for missing lock path")
	}
}
