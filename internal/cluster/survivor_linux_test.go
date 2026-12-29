//go:build linux

package cluster

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSurvivorProbeCleanupFailureReported(t *testing.T) {
	dir := t.TempDir()
	ctl, run := filepath.Join(dir, "ctl"), filepath.Join(dir, "run")
	// No actual service manager: version check succeeds, cleanup lookup
	// is unavailable, and no owned unit may be inferred.
	if err := os.WriteFile(ctl, []byte("#!/bin/sh\nif test \"$3\" = --property=Version; then exit 0; fi\nprintf private-lookup-token; exit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(run, []byte("#!/bin/sh\nprintf 'missing delegated controller: cpu\\nprivate-run-token\\n'; exit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	err := (manager{ctl: ctl, run: run, probe: "synthetic-test-probe"}).ensureBus(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unsupported host: missing delegated controller: cpu") ||
		!strings.Contains(err.Error(), "bounded transient probe cleanup could not be confirmed") ||
		strings.Contains(err.Error(), "private-") {
		t.Fatalf("missing/redaction-invalid cleanup uncertainty: %v", err)
	}
}

// Structural guard only: there is no reliable kernel interleaving seam
// between the immediate initial check and nonblocking flock. Pair with
// TestPersistentPurgeIntentBlocksAbandonedRoot (behavioral marker refusal).
func TestSurvivorPurgeMarkerRecheckedUnderLock(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "state.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if v, ok := d.(*ast.FuncDecl); ok && v.Name.Name == "openLocationMaybeAbsent" {
			fn = v
			break
		}
	}
	if fn == nil {
		t.Fatal("lifecycle open missing")
	}
	callName := func(c *ast.CallExpr) string {
		switch v := c.Fun.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			return v.Sel.Name
		}
		return ""
	}
	containsCall := func(n ast.Node, name string) bool {
		found := false
		ast.Inspect(n, func(v ast.Node) bool {
			if c, ok := v.(*ast.CallExpr); ok && callName(c) == name {
				found = true
			}
			return !found
		})
		return found
	}
	var pre, lock, post, child = -1, -1, -1, -1
	for i, s := range fn.Body.List {
		if containsCall(s, "Flock") {
			lock = i
		}
		if containsCall(s, "openPrivateChild") {
			child = i
		}
		guard, ok := s.(*ast.IfStmt)
		if !ok || guard.Init == nil || !containsCall(guard.Init, "refusePendingPurge") {
			continue
		}
		// Verify actual error branch is err != nil and returns error.
		b, ok := guard.Cond.(*ast.BinaryExpr)
		if !ok || b.Op != token.NEQ {
			continue
		}
		x, okX := b.X.(*ast.Ident)
		y, okY := b.Y.(*ast.Ident)
		if !okX || !okY || x.Name != "err" || y.Name != "nil" {
			continue
		}
		if len(guard.Body.List) == 0 {
			continue
		}
		ret, ok := guard.Body.List[len(guard.Body.List)-1].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 2 {
			continue
		}
		r, ok := ret.Results[1].(*ast.Ident)
		if !ok || r.Name != "err" {
			continue
		}
		if lock < 0 {
			pre = i
		} else if containsCall(guard.Body, "close") {
			post = i
		}
	}
	if !(0 <= pre && pre < lock && lock < post && post < child) {
		t.Fatalf("expected marker refusal before flock, and marker recheck + close/refusal after flock and before child open: %d %d %d %d", pre, lock, post, child)
	}
}

func TestSurvivorFinalizeNeedsConfirmedRemoval(t *testing.T) {
	l, s := preparedIntentFixture(t)
	p, err := beginPersistentPurgeIntent(l, s)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	s.ServerInvocation, s.ServerCGroup = "", ""
	if err = l.save(s); err != nil {
		t.Fatal(err)
	}
	retained := filepath.Join(t.TempDir(), "retained")
	if err = os.Rename(l.path("data"), retained); err != nil {
		t.Fatal(err)
	}
	// Data absence alone is not a successful reaped helper + fsync.
	if err = p.finalize(); err == nil || !strings.Contains(err.Error(), "data removal not confirmed") {
		t.Fatalf("finalization without confirmed removal not refused: %v", err)
	}
	if err = refusePendingPurge(l.rootDir); !errors.Is(err, errPendingPurge) {
		t.Fatal("pending marker lost", err)
	}
	if _, err = os.Lstat(l.path("state.json")); err != nil {
		t.Fatal("state metadata lost", err)
	}
	if b, err := os.ReadFile(filepath.Join(retained, "persistent/postgres/canary")); err != nil || string(b) != "retain" {
		t.Fatal("retained data modified", err)
	}
}
