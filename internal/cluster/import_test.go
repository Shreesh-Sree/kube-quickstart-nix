//go:build linux

package cluster

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportToolsFromEnvValidation(t *testing.T) {
	t.Setenv("NIXNETES_NSENTER", "/usr/bin/nsenter")
	t.Setenv("NIXNETES_K3S", "/usr/bin/k3s")
	if _, _, err := importToolsFromEnv(); err == nil {
		t.Fatal("expected error for non-nix-store nsenter")
	}
}

func TestImportRequiresRegularFile(t *testing.T) {
	dir := t.TempDir()
	fakeExe := filepath.Join("/nix/store", "00000000000000000000000000000000-fake")
	t.Setenv("NIXNETES_NSENTER", fakeExe)
	t.Setenv("NIXNETES_K3S", fakeExe)
	var out, errout bytes.Buffer
	err := importImageArchive(context.Background(), manager{cgroupRoot: dir}, &State{ServerCGroup: "/user.slice/test"}, dir, &out, &errout)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestFindContainerdTargetPIDRejectsMissingCGroup(t *testing.T) {
	dir := t.TempDir()
	if _, err := findContainerdTargetPID(dir, ""); err == nil {
		t.Fatal("expected error for empty cgroup")
	}
	if _, err := findContainerdTargetPID(dir, "relative/path"); err == nil {
		t.Fatal("expected error for relative cgroup")
	}
	cgDir := filepath.Join(dir, "user.slice", "unit", "evac")
	if err := os.MkdirAll(cgDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := findContainerdTargetPID(dir, "/user.slice/unit")
	if err == nil || !strings.Contains(err.Error(), "no isolated containerd process") {
		t.Fatalf("unexpected error: %v", err)
	}
}
