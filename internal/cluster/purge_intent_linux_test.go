//go:build linux

package cluster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func preparedIntentFixture(t *testing.T) (*location, *State) {
	t.Helper()
	l, s := persistentPurgeFixture(t, true)
	if err := preparePersistent(l, s); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(l.path("data/persistent/postgres/canary"), []byte("retain")); err != nil {
		t.Fatal(err)
	}
	return l, s
}
func TestPersistentPurgeIntentDirectHelperRefusesWithoutLiveIntent(t *testing.T) {
	l, s := preparedIntentFixture(t)
	if err := purgeManagedDataContext(context.Background(), l, s); err == nil || !strings.Contains(err.Error(), "no live durable intent") {
		t.Fatal("direct persistent helper was not refused", err)
	}
	if got, e := os.ReadFile(l.path("data/persistent/postgres/canary")); e != nil || string(got) != "retain" {
		t.Fatal("data modified", e)
	}
}
func TestPersistentPurgeIntentBlocksAbandonedRoot(t *testing.T) {
	l, s := preparedIntentFixture(t)
	p, e := beginPersistentPurgeIntent(l, s)
	if e != nil {
		t.Fatal(e)
	}
	// Simulate the owning CLI disappearing before a destructive helper
	// can be reaped. The persisted refusal survives dropping all FDs.
	p.close()
	l.close()
	if e := refusePendingPurgeAtPath(l.root); !errors.Is(e, errPendingPurge) {
		t.Fatal("early startup preflight gate missed pending intent", e)
	}
	for _, name := range []string{"trial", "different"} {
		for _, create := range []bool{false, true} {
			x, e := openLocationMaybeAbsent(l.root, name, create, true)
			if x != nil {
				x.close()
			}
			if !errors.Is(e, errPendingPurge) {
				t.Fatalf("pending intent bypassed for %s create=%v: %v", name, create, e)
			}
		}
	}
	if _, e := os.Lstat(filepath.Join(l.root, "different")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("new cluster path created", e)
	}
	if b, e := os.ReadFile(l.path("data/persistent/postgres/canary")); e != nil || string(b) != "retain" {
		t.Fatal("data modified", e)
	}
}

func TestPersistentPurgeIntentCollisionRefuses(t *testing.T) {
	for _, mode := range []string{"empty", "symlink", "directory", "fifo", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			l, s := preparedIntentFixture(t)
			marker := filepath.Join(l.root, purgeIntentName)
			outside := filepath.Join(t.TempDir(), "outside")
			if e := writePrivate(outside, []byte("foreign")); e != nil {
				t.Fatal(e)
			}
			var e error
			switch mode {
			case "empty":
				e = writePrivate(marker, nil)
			case "symlink":
				e = os.Symlink(outside, marker)
			case "directory":
				e = os.Mkdir(marker, 0700)
			case "fifo":
				e = syscall.Mkfifo(marker, 0600)
			case "hardlink":
				e = os.Link(outside, marker)
			}
			if e != nil {
				t.Fatal(e)
			}
			if p, e := beginPersistentPurgeIntent(l, s); e == nil {
				p.close()
				t.Fatal("intent collision accepted")
			}
			if e := refusePendingPurge(l.rootDir); !errors.Is(e, errPendingPurge) {
				t.Fatal("collision not refused", e)
			}
			if got, e := os.ReadFile(outside); e != nil || string(got) != "foreign" {
				t.Fatal("foreign file modified", e)
			}
		})
	}
}
func TestPersistentPurgeIntentFinalizeOnlyAfterConfirmedAbsence(t *testing.T) {
	l, s := preparedIntentFixture(t)
	p, e := beginPersistentPurgeIntent(l, s)
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	// Mirror downContext's stopped-state save before data cleanup.
	s.ServerInvocation, s.ServerCGroup = "", ""
	if e = l.save(s); e != nil {
		t.Fatal(e)
	}
	if e = p.finalize(); e == nil {
		t.Fatal("unconfirmed finalize accepted")
	}
	if e = p.confirmDataRemoved(); e == nil {
		t.Fatal("present data accepted")
	}
	// No recursive deletion, merely move the synthetic directory away
	// as a stand-in for the already-reaped helper's successful exit.
	retained := filepath.Join(t.TempDir(), "retained")
	if e = os.Rename(l.path("data"), retained); e != nil {
		t.Fatal(e)
	}
	if e = p.confirmDataRemoved(); e != nil {
		t.Fatal(e)
	}
	if e = preflightPurgeMetadata(l, s, false, false); e != nil {
		t.Fatal(e)
	}
	if e = p.finalize(); e != nil {
		t.Fatal(e)
	}
	if e = refusePendingPurge(l.rootDir); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(l.dir); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("cluster target remains", e)
	}
	if got, e := os.ReadFile(filepath.Join(retained, "persistent/postgres/canary")); e != nil || string(got) != "retain" {
		t.Fatal("synthetic retained data modified", e)
	}
	l.close()
	n, e := openLocation(l.root, "other", true)
	if e != nil {
		t.Fatal(e)
	}
	n.close()
}
func TestPersistentPurgeIntentFinalizeRefusesReplacement(t *testing.T) {
	for _, mode := range []string{"data", "marker", "state", "root", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			l, s := preparedIntentFixture(t)
			p, e := beginPersistentPurgeIntent(l, s)
			if e != nil {
				t.Fatal(e)
			}
			defer p.close()
			s.ServerInvocation, s.ServerCGroup = "", ""
			if e = l.save(s); e != nil {
				t.Fatal(e)
			}
			retained := filepath.Join(t.TempDir(), "retained")
			if e = os.Rename(l.path("data"), retained); e != nil {
				t.Fatal(e)
			}
			if e = p.confirmDataRemoved(); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "data":
				if e = os.Mkdir(l.path("data"), 0700); e != nil {
					t.Fatal(e)
				}
			case "marker":
				if e = writePrivate(filepath.Join(l.root, purgeIntentName), []byte("replacement")); e != nil {
					t.Fatal(e)
				}
			case "state":
				s.Token = "0123456789abcdef0123456789abcdef"
				if s.Token == p.record.Token {
					s.Token = "abcdef0123456789abcdef0123456789"
				}
				if e = l.save(s); e != nil {
					t.Fatal(e)
				}
			case "unknown":
				if e = writePrivate(l.path("unknown"), []byte("foreign")); e != nil {
					t.Fatal(e)
				}
			case "root":
				// Original descriptor still anchors original intent. A
				// renamed root is outside supported same-UID cooperation;
				// this invocation must at least refuse observed replacement.
				oldRoot := l.root + "-retained"
				if e = os.Rename(l.root, oldRoot); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(l.root, 0700); e != nil {
					t.Fatal(e)
				}
			}
			if e = p.finalize(); e == nil {
				t.Fatal("replacement finalized")
			} else {
				expected := map[string]string{"data": "not positively absent", "marker": "intent changed", "state": "metadata identity changed", "root": "directory changed", "unknown": "unknown state entry"}
				if !strings.Contains(e.Error(), expected[mode]) {
					t.Fatalf("wrong refusal for %s: %v", mode, e)
				}
			}
			if e = refusePendingPurge(l.rootDir); !errors.Is(e, errPendingPurge) {
				t.Fatal("pending intent cleared", e)
			}
			if got, e := os.ReadFile(filepath.Join(retained, "persistent/postgres/canary")); e != nil || string(got) != "retain" {
				t.Fatal("retained fixture data modified", e)
			}
		})
	}
}
