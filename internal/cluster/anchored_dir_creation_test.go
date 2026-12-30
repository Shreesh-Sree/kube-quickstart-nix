//go:build linux

package cluster

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAnchoredStateDirectoryCreation(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	inside := filepath.Join(root, "inside")
	for _, p := range []string{outside, inside} {
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(inside, "alias")
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	if err := secureDir(filepath.Join(alias, "new", "state"), true); err == nil {
		t.Fatal("symlink ancestor accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created descendant through symlink: %v", err)
	}
	if _, err := openLocation(filepath.Join(alias, "new", "state"), "trial", true); err == nil {
		t.Fatal("aliased root accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created root/lock through symlink: %v", err)
	}
	if err := secureDir(alias, true); err == nil {
		t.Fatal("final symlink accepted")
	}
	regular := filepath.Join(inside, "regular")
	if err := os.WriteFile(regular, []byte("sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := secureDir(filepath.Join(regular, "new"), true); err == nil {
		t.Fatal("file ancestor accepted")
	}
	if b, err := os.ReadFile(regular); err != nil || string(b) != "sentinel" {
		t.Fatalf("file changed: %q %v", b, err)
	}

	state := filepath.Join(inside, "missing", "nested", "state")
	if err := secureDir(state, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only absent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inside, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only created ancestor")
	}
	l, err := openLocation(state, "trial", true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	for _, p := range []string{filepath.Join(inside, "missing"), filepath.Join(inside, "missing", "nested"), state, l.dir} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("mode mismatch %s: %v %v", p, st, err)
		}
	}
	if other, err := openLocation(state, "trial", true); !errors.Is(err, errLifecycleBusy) {
		if other != nil {
			other.close()
		}
		t.Fatalf("flock mismatch %v", err)
	}
}

func TestAnchoredStateChildRefusal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	outside := t.TempDir()
	if err := secureDir(root, true); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "trial")
	if err := os.Symlink(outside, child); err != nil {
		t.Fatal(err)
	}
	if l, err := openLocation(root, "trial", true); err == nil {
		l.close()
		t.Fatal("symlink child accepted")
	}
	if items, err := os.ReadDir(outside); err != nil || len(items) != 0 {
		t.Fatalf("outside modified: %v %v", items, err)
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	l, err := openLocationMaybeAbsent(root, "trial", false, true)
	if err != nil {
		t.Fatal(err)
	}
	l.close()
	if _, err := os.Lstat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status created missing child: %v", err)
	}
	if err := os.Mkdir(child, 0755); err != nil {
		t.Fatal(err)
	}
	// The CLI sets umask077; explicitly create the deliberately unsafe
	// fixture mode so this regression remains meaningful in a full run.
	if err := os.Chmod(child, 0755); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(child); err != nil || st.Mode().Perm() != 0755 {
		t.Fatalf("invalid unsafe-mode fixture: %v %v", st, err)
	}
	if l, err := openLocation(root, "trial", true); err == nil {
		l.close()
		t.Fatal("non-private existing child accepted")
	}
	if st, err := os.Stat(child); err != nil || st.Mode().Perm() != 0755 {
		t.Fatalf("existing permissions changed: %v %v", st, err)
	}
}
