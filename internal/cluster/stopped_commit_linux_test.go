//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStoppedMetadataCommitFailureRetainsEverything(t *testing.T) {
	for _, purge := range []bool{false, true} {
		for _, tc := range []struct {
			name        string
			err         error
			afterRename bool
		}{
			{"ENOSPC-write", syscall.ENOSPC, false},
			{"EIO-write", syscall.EIO, false},
			{"ENOSPC-dir-sync", syscall.ENOSPC, true},
			{"EIO-dir-sync", syscall.EIO, true},
		} {
			mode := "ordinary/"
			if purge {
				mode = "purge/"
			}
			t.Run(mode+tc.name, func(t *testing.T) {
				l, s := persistentPurgeFixture(t, true)
				if err := preparePersistent(l, s); err != nil {
					t.Fatal(err)
				}
				paths := []string{"data/persistent/postgres/canary", "data/kubeconfig", "kubeconfig.json", "server.log"}
				for _, p := range paths {
					if err := writePrivate(l.path(p), []byte("retain")); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.ReadFile(l.path("state.json"))
				if err != nil {
					t.Fatal(err)
				}
				inv, cgroup := s.ServerInvocation, s.ServerCGroup
				m, stop := fakeBusyManager(t, s)
				called := false
				commit := func(loc *location, prior, stopped *State) error {
					called = true
					if _, e := os.Stat(stop); e != nil {
						t.Fatal("save precedes exact stop", e)
					}
					if stopped.ServerInvocation != "" || stopped.ServerCGroup != "" {
						t.Fatal("stop metadata not blank")
					}
					write := privateWriteAt
					syncDir := (*os.File).Sync
					if tc.afterRename {
						syncDir = func(*os.File) error { return tc.err }
					} else {
						write = func(*os.File, string, []byte) error { return tc.err }
					}
					return persistStoppedStateWith(loc, prior, stopped, write, syncDir)
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				var out bytes.Buffer
				err = downContextWithCommit(ctx, m, l, s, options{purge: purge}, &out, commit)
				if !called || !errors.Is(err, tc.err) || !strings.Contains(err.Error(), "server stopped, but stopped-state metadata commit unconfirmed") || !strings.Contains(err.Error(), "credential exports retained (not revoked); no purge attempted") || out.Len() != 0 {
					t.Fatal("missing fail-closed stop outcome", err, out.String())
				}
				if s.ServerInvocation != inv || s.ServerCGroup != cgroup {
					t.Fatal("in-memory identity cleared on uncertain commit")
				}
				after, err := os.ReadFile(l.path("state.json"))
				if err != nil {
					t.Fatal(err)
				}
				if tc.afterRename {
					recorded, err := l.read()
					if err != nil || recorded.Token != s.Token || recorded.PersistentInode != s.PersistentInode || recorded.ServerInvocation != "" || recorded.ServerCGroup != "" {
						t.Fatal("post-rename failure state unexpected", err)
					}
				} else if !bytes.Equal(before, after) {
					t.Fatal("pre-write failure changed metadata")
				}
				for _, p := range paths {
					got, e := os.ReadFile(l.path(p))
					if e != nil || string(got) != "retain" {
						t.Fatal("credential/data mutation despite uncertain commit", p, e)
					}
				}
				_, err = os.Lstat(filepath.Join(l.root, purgeIntentName))
				if purge {
					if err != nil {
						t.Fatal("purge intent was cleared", err)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("ordinary stop created purge intent", err)
				}
				if !purge {
					recorded, e := l.read()
					if e != nil {
						t.Fatal(e)
					}
					if e = down(m, l, recorded, options{timeout: time.Second}, io.Discard); e != nil {
						t.Fatal("retry after disk failure refused", e)
					}
					if _, e = os.Stat(l.path("data/persistent/postgres/canary")); e != nil {
						t.Fatal("retry lost data", e)
					}
					for _, p := range []string{"data/kubeconfig", "kubeconfig.json"} {
						if _, e = os.Stat(l.path(p)); !errors.Is(e, os.ErrNotExist) {
							t.Fatal("retry left credentials", p, e)
						}
					}
				}
			})
		}
	}
}

func TestStoppedCommitRefusesChangedGenerationOrUnsafeState(t *testing.T) {
	for _, mode := range []string{"different-invocation", "different-ownership", "non-stop-change", "linked-state"} {
		t.Run(mode, func(t *testing.T) {
			l, prior := persistentPurgeFixture(t, true)
			stopped := *prior
			stopped.ServerInvocation, stopped.ServerCGroup = "", ""
			switch mode {
			case "different-invocation", "different-ownership":
				replaced := *prior
				if mode == "different-invocation" {
					replaced.ServerInvocation = strings.Repeat("b", 32)
				} else {
					replaced.Token = strings.Repeat("c", 32)
				}
				if err := l.save(&replaced); err != nil {
					t.Fatal(err)
				}
			case "non-stop-change":
				stopped.Memory++
			case "linked-state":
				if err := os.Link(l.path("state.json"), l.path("state-hardlink")); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(l.path("state.json"))
			if err != nil {
				t.Fatal(err)
			}
			called := false
			write := func(*os.File, string, []byte) error { called = true; return nil }
			if err = persistStoppedStateWith(l, prior, &stopped, write, (*os.File).Sync); err == nil || called {
				t.Fatal("replacement or invalid state accepted", err)
			}
			after, err := os.ReadFile(l.path("state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal modified state", err)
			}
		})
	}
}
