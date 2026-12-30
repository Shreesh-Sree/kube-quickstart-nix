//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func contextExpired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	d, ok := ctx.Deadline()
	return ok && !time.Now().Before(d)
}

func snapshotTarget(ctx context.Context, m manager, o options) (generation, bool, error) {
	if contextExpired(ctx) {
		return generation{}, false, context.DeadlineExceeded
	}
	// Read existing root and cluster state without opening/creating the
	// lock or any credential. Atomic state replacement is read-only.
	d, e := openPrivateDirectory(o.root)
	if errors.Is(e, os.ErrNotExist) {
		return generationOf(o.root, o.name, nil), false, nil
	}
	if e != nil {
		return generation{}, false, e
	}
	e = refusePendingPurge(d)
	d.Close()
	if e != nil {
		return generation{}, false, e
	}
	l := &location{root: o.root, dir: filepath.Join(o.root, o.name), name: o.name}
	s, e := l.read()
	if errors.Is(e, os.ErrNotExist) {
		return generationOf(o.root, o.name, nil), false, nil
	}
	if e != nil {
		return generation{}, false, errors.New("busy target state unreadable; no operation performed")
	}
	g := generationOf(o.root, o.name, s)
	u, e := m.showContext(ctx, s.serverUnit())
	if e != nil {
		return generation{}, false, e
	}
	if e = verifyOwned(u, s.description(), s.ServerInvocation); e != nil {
		return generation{}, false, errors.New("busy target identity refused")
	}
	if !u.running() && validToken.MatchString(u.Invocation) && strings.Trim(u.Invocation, "0") != "" && u.Invocation != g.invocation {
		return generation{}, false, errors.New("busy stopped invocation mismatch")
	}
	if u.running() {
		if !g.known() || u.Invocation != g.invocation || u.CGroup != g.cgroup {
			return generation{}, false, errors.New("busy target invocation/cgroup unknown; retry after identity recorded")
		}
		return g, true, nil
	}
	if g.invocation == "" && g.cgroup != "" {
		return generation{}, false, errors.New("busy stopped target identity inconsistent")
	}
	if g.invocation != "" && !g.known() {
		return generation{}, false, errors.New("busy recorded stopped identity invalid")
	}
	return g, false, nil
}

// A poll or busy response is an informational snapshot, not a full
// readiness observation. Do not occupy the full 45s status budget (or
// the manager's ordinary 5s command cap). Down's latched target snapshot
// keeps its own caller-owned budget and is unchanged.
const statusSnapshotBudget = 2 * time.Second

func observeStatusSnapshot(parent context.Context, m manager, o options) (generation, bool, error) {
	ctx, cancel := context.WithTimeout(parent, statusSnapshotBudget)
	defer cancel()
	g, running, err := snapshotTarget(ctx, m, o)
	if contextExpired(ctx) {
		if ctx.Err() != nil {
			return generation{}, false, ctx.Err()
		}
		return generation{}, false, context.DeadlineExceeded
	}
	return g, running, err
}

// Quick mode is explicitly informational, never reports Ready, never probes
// the API or exports credentials. Nonzero exit prevents accidental use as a
// readiness gate even if the exact unit was observed.
func quickStatusSnapshot(ctx context.Context, m manager, o options, out io.Writer) error {
	g, running, err := observeStatusSnapshot(ctx, m, o)
	if err != nil {
		return fmt.Errorf("quick status indeterminate: %w", err)
	}
	if g.absent {
		fmt.Fprintln(out, "target state not observed (snapshot only)")
	} else if running {
		fmt.Fprintln(out, "current exact unit observed (readiness not verified)")
	} else {
		fmt.Fprintln(out, "target unit observed inactive (snapshot only)")
	}
	return errors.New("quick status: readiness not verified; use status for full verification")
}

func busyStatus(ctx context.Context, m manager, o options, out io.Writer) error {
	g, running, e := observeStatusSnapshot(ctx, m, o)
	if e != nil {
		return fmt.Errorf("%w; status indeterminate: %w", errLifecycleBusy, e)
	}
	if g.absent {
		fmt.Fprintln(out, "lifecycle operation active; target state not observed")
		return errLifecycleBusy
	}
	if running {
		fmt.Fprintln(out, "lifecycle operation active; current exact unit observed (readiness not verified)")
	} else {
		fmt.Fprintln(out, "lifecycle operation active; target unit observed inactive (snapshot only)")
	}
	return errLifecycleBusy
}
func waitBusyDown(ctx context.Context, m manager, o options, out io.Writer) error {
	initial, active, e := snapshotTarget(ctx, m, o)
	if e != nil {
		return e
	}
	return waitLatchedDown(ctx, m, o, out, initial, active)
}
func waitLatchedDown(ctx context.Context, m manager, o options, out io.Writer, initial generation, active bool) error {
	requested := false
	if active {
		code, e := requestCancellation(ctx, initial, peerUID)
		if e == nil && (code == ackCanceled || code == alreadyCanceled) {
			requested = true
			fmt.Fprintln(out, "startup cancellation requested; waiting for verified serialized cleanup")
		}
	}
	for !contextExpired(ctx) {
		l, e := openLocationMaybeAbsent(o.root, o.name, false, true)
		if errors.Is(e, errLifecycleBusy) {
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		if errors.Is(e, os.ErrNotExist) {
			// No root observed. Never create or adopt on this path.
			fmt.Fprintln(out, "target state absent; no further action")
			return nil
		}
		if e != nil {
			return e
		}
		defer l.close()
		if contextExpired(ctx) {
			return errors.New("down budget expired after acquiring lifecycle lock; no stop attempted; retry")
		}
		s, e := l.read()
		if errors.Is(e, os.ErrNotExist) {
			return reportAbsentDown(l, out, "target state absent; no further action")
		}
		if e != nil {
			return errors.New("target metadata unreadable after lock; refusing cleanup")
		}
		current := generationOf(o.root, o.name, s)
		if !initial.matches(current) {
			return errors.New("target generation changed while waiting; refusing cleanup; retry explicitly")
		}
		// For a blank initial identity, normal stoppedContext refuses an
		// active unrecorded unit. No generation may be adopted here.
		observed, _, e := snapshotTarget(ctx, m, o)
		if e != nil || !initial.matches(observed) {
			return errors.New("target identity changed or could not be verified under lock; refusing cleanup")
		}
		return downContext(ctx, m, l, s, o, out)
	}
	if requested {
		return errors.New("startup cancellation requested; down budget expired, serialized cleanup unconfirmed; retry")
	}
	return errors.New("down budget expired: lifecycle/command lock busy; finish the active command and retry; no concurrent stop attempted")
}
