//go:build linux

package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const interruptedFixtureCanary = "synthetic-ownership-token-never-print"

// Self-contained test child mirrors the legacy writer's CreateTemp, write
// and fsync, then waits before rename. Parent kills only this exact child.
// No real metadata, credentials, service manager or external tools.
func TestKilledLegacyStateWriterHelper(t *testing.T) {
	var payload []string
	for i, arg := range os.Args {
		if arg == "--" {
			payload = os.Args[i+1:]
			break
		}
	}
	if len(payload) == 0 {
		return
	}
	if len(payload) != 2 {
		os.Exit(90)
	}
	f, err := os.CreateTemp(payload[0], ".nixnetes-")
	if err != nil {
		os.Exit(91)
	}
	if _, err = f.WriteString(interruptedFixtureCanary); err != nil {
		os.Exit(92)
	}
	if err = f.Sync(); err != nil {
		os.Exit(93)
	}
	if err = f.Close(); err != nil {
		os.Exit(94)
	}
	if err = os.WriteFile(payload[1], []byte("ready"), 0600); err != nil {
		os.Exit(95)
	}
	time.Sleep(30 * time.Second)
	os.Exit(96) // must be killed before rename
}

func killLegacyStateFixture(t *testing.T, l *location) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.CommandContext(ctx, fixtureBinary(t), "-test.run=^TestKilledLegacyStateWriterHelper$", "--", l.dir, ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	joined := false
	defer func() {
		if !joined {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := awaitPreflightMarker(ctx, ready, "ready"); err != nil {
		t.Fatal("fixture failed to reach pre-rename boundary", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	joined = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !exit.ProcessState.Sys().(syscall.WaitStatus).Signaled() || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("fixture child was not killed at the write boundary")
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var stage string
	for _, ent := range entries {
		if n := ent.Name(); strings.HasPrefix(n, ".nixnetes-") && n != ".nixnetes-data-owner" {
			if stage != "" {
				t.Fatal("unexpected multiple fixture stages")
			}
			stage = n
		}
	}
	if stage == "" || interruptedPrivateStageName.MatchString(stage) {
		t.Fatal("legacy decimal fixture missing")
	}
	return stage
}

func TestKilledLegacyStateWriterRetainsMetadata(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing-state-%t", existing), func(t *testing.T) {
			l, err := openLocation(filepath.Join(t.TempDir(), "state"), "trial", true)
			if err != nil {
				t.Fatal(err)
			}
			defer l.close()
			s := &State{Token: "0123456789abcdef0123456789abcdef"}
			if existing {
				if err = l.save(s); err != nil {
					t.Fatal(err)
				}
				if err = writePrivate(l.path("kubeconfig.json"), []byte("synthetic-retained")); err != nil {
					t.Fatal(err)
				}
			}
			stage := killLegacyStateFixture(t, l)
			before, err := os.Lstat(l.path(stage))
			if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 {
				t.Fatal("fixture identity unavailable")
			}
			var out bytes.Buffer
			if existing {
				// Existing state path goes through preflight and cleanup; neither
				// may unlink a recognized interrupted stage or other export.
				for _, op := range []func(*State, bool) error{l.preflightCredentialCleanup, l.removeCredentials} {
					err = op(s, true)
					if !errors.Is(err, errInterruptedPrivateStage) {
						t.Fatal("legacy stage not refused")
					}
					if strings.Contains(err.Error(), stage) || strings.Contains(err.Error(), interruptedFixtureCanary) {
						t.Fatal("stage identity or payload disclosed")
					}
				}
				raw, err := os.ReadFile(l.path("kubeconfig.json"))
				if err != nil || string(raw) != "synthetic-retained" {
					t.Fatal("existing export changed")
				}
			} else {
				if _, err = l.read(); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("fixture has unexpected state")
				}
				err = reportAbsentDown(l, &out, "not created")
				if !errors.Is(err, errInterruptedPrivateStage) || out.Len() != 0 {
					t.Fatal("missing state falsely reported absent")
				}
				if strings.Contains(err.Error(), stage) || strings.Contains(err.Error(), interruptedFixtureCanary) {
					t.Fatal("stage identity or payload disclosed")
				}
			}
			after, err := os.Lstat(l.path(stage))
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("stage identity changed")
			}
			raw, err := os.ReadFile(l.path(stage)) // read only the synthetic test canary
			if err != nil || string(raw) != interruptedFixtureCanary {
				t.Fatal("stage bytes changed")
			}
		})
	}
}

func TestAbsentDownInventoryNeverAdopts(t *testing.T) {
	for _, mode := range []string{"absent", "empty", "unknown", "numeric-symlink", "hex", "bound"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			l, err := openLocation(root, "trial", true)
			if err != nil {
				t.Fatal(err)
			}
			var stage string
			switch mode {
			case "absent":
				err = os.Remove(l.dir)
			case "unknown":
				err = writePrivate(l.path("foreign"), []byte("retain"))
			case "numeric-symlink":
				stage = ".nixnetes-42"
				err = os.Symlink(filepath.Join(t.TempDir(), "nonexistent"), l.path(stage))
			case "hex":
				stage = ".nixnetes-" + strings.Repeat("b", 32)
				err = writePrivate(l.path(stage), []byte("retain"))
			case "bound":
				for i := 0; i < 129; i++ {
					if err = writePrivate(l.path(fmt.Sprintf("unknown-%03d", i)), nil); err != nil {
						break
					}
				}
			}
			if err != nil {
				l.close()
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = reportAbsentDown(l, &out, "not created")
			l.close()
			wantSuccess := mode == "absent" || mode == "empty"
			if (err == nil) != wantSuccess || (out.Len() > 0) != wantSuccess {
				t.Fatalf("wrong absent-state outcome: mode=%s err=%v", mode, err)
			}
			if stage != "" && (!errors.Is(err, errInterruptedPrivateStage) || strings.Contains(err.Error(), stage)) {
				t.Fatal("stage refusal missing or exposed")
			}
			if mode == "bound" && !errors.Is(err, errPrivateStageInventory) {
				t.Fatal("unbounded inventory accepted")
			}
			// Serialized down after acquiring the same root-wide lock must
			// independently refuse or report absence, not trust its initial
			// snapshot or attempt to adopt a target with missing state.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			out.Reset()
			err = waitLatchedDown(ctx, manager{}, options{root: root, name: "trial"}, &out, generationOf(root, "trial", nil), false)
			if (err == nil) != wantSuccess || (out.Len() > 0) != wantSuccess {
				t.Fatalf("wrong serialized absent-state outcome: mode=%s err=%v", mode, err)
			}
			if stage != "" {
				if !errors.Is(err, errInterruptedPrivateStage) {
					t.Fatal("serialized down ignored stage")
				}
				if _, err = os.Lstat(filepath.Join(root, "trial", stage)); err != nil {
					t.Fatal("stage not retained")
				}
			}
		})
	}
}
