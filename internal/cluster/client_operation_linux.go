//go:build linux

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultUserRequestTimeout   = 30 * time.Second
	defaultUserOperationTimeout = 180 * time.Second
	maxUserRequestTimeout       = 120 * time.Second
	maxUserOperationTimeout     = 10 * time.Minute
)

func validateUserClientTimeouts(request, operation time.Duration) error {
	if request < time.Second || request > maxUserRequestTimeout || operation < time.Second || operation > maxUserOperationTimeout || request > operation {
		return errors.New("invalid kubectl wrapper timeouts: request 1s–120s, operation 1s–10m, request no greater than operation")
	}
	return nil
}

// Ordinary user path only. Internal health probes keep their existing
// fixed five-second request flag and short caller-owned context.
func (l *location) operationClientArgs(learner bool, request time.Duration, args ...string) []string {
	name, cache := "kubeconfig.json", "data/client-home/cache"
	if learner {
		name, cache = learnerCredentialName, "data/learner-client-home/cache"
	}
	return append([]string{"--kubeconfig", l.path(name), "--cache-dir", l.path(cache), "--request-timeout=" + request.String()}, args...)
}

func userClientContext(parent context.Context, wall time.Duration, cutoff time.Time) (context.Context, context.CancelFunc, bool, error) {
	if wall < time.Second || wall > maxUserOperationTimeout {
		return nil, nil, false, errors.New("invalid kubectl operation timeout")
	}
	if contextExpired(parent) {
		if parent.Err() != nil {
			return nil, nil, false, parent.Err()
		}
		return nil, nil, false, context.DeadlineExceeded
	}
	cutoffLimited := false
	if !cutoff.IsZero() {
		left := time.Until(cutoff)
		if left <= 0 {
			return nil, nil, true, context.DeadlineExceeded
		}
		if left <= wall {
			wall = left
			cutoffLimited = true
		}
	}
	if d, ok := parent.Deadline(); ok && time.Until(d) < wall {
		cutoffLimited = false
	}
	ctx, cancel := context.WithTimeout(parent, wall)
	return ctx, cancel, cutoffLimited, nil
}

func userClientResult(e, errorContext error, cutoffLimited, started bool) error {
	if errorContext == nil || (!errors.Is(errorContext, context.Canceled) && !errors.Is(errorContext, context.DeadlineExceeded)) {
		return e
	}
	if !started {
		if cutoffLimited && errors.Is(errorContext, context.DeadlineExceeded) {
			return fmt.Errorf("learner local cutoff reached before kubectl launch; workload retained: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("kubectl interrupted before launch; workload retained: %w", errorContext)
	}
	if errors.Is(errorContext, context.Canceled) {
		return fmt.Errorf("kubectl canceled; server outcome may be uncertain; inspect owned resources before retrying: %w", context.Canceled)
	}
	if cutoffLimited {
		return fmt.Errorf("learner local cutoff reached; kubectl stopped; server outcome may be uncertain; workload retained: %w", context.DeadlineExceeded)
	}
	return fmt.Errorf("kubectl operation timed out; server outcome may be uncertain; inspect owned resources before retrying: %w", context.DeadlineExceeded)
}

// Called only after exact generation, pinned client, private environment and
// argument guards have passed. Keep lifecycle flock inherited until direct
// child exits/reaps. No shell, no process-group kill, no automatic retry.
func runUserClient(parent context.Context, l *location, binary string, args, env []string, stdin io.Reader, out, errout io.Writer, wall time.Duration, cutoff time.Time, explicitTTY bool) (result error) {
	ctx, cancel, limited, e := userClientContext(parent, wall, cutoff)
	if e != nil {
		return userClientResult(e, e, limited, false)
	}
	defer cancel()
	c := exec.CommandContext(ctx, binary, args...)
	releaseThread := retainClientLock(c, l)
	defer releaseThread()
	c.Env = env
	c.Stdin = stdin
	c.Stdout = out
	c.Stderr = errout
	// Bound inherited I/O pipe drain. Normal terminal file descriptors remain
	// direct; this does not promise cancellation of external server requests.
	c.WaitDelay = time.Second
	terminal := snapshotClientTerminal(stdin, out, explicitTTY)
	// A redirected explicitly interactive client is special: never
	// restore on normal pager/client exit or a deadline/exit race.
	// Record only a successful wrapper-initiated exact-child kill.
	var wrapperKilled atomic.Bool
	if terminal != nil && terminal.cancelOnly {
		kill := c.Cancel
		c.Cancel = func() error {
			err := kill()
			if err == nil {
				wrapperKilled.Store(true)
			}
			return err
		}
	}
	if e = c.Start(); e != nil {
		if ctx.Err() != nil {
			return userClientResult(e, ctx.Err(), limited, false)
		}
		return errors.New("pinned kubectl could not start; inspect selected profile")
	}
	e = c.Wait()
	// Wait has reaped the direct child before restoring the caller's TTY.
	// Keep the original operation/cancellation error, even on restore refusal.
	defer func() {
		if terminal == nil || c.ProcessState == nil {
			return
		}
		if terminal.cancelOnly {
			status, ok := c.ProcessState.Sys().(syscall.WaitStatus)
			if !wrapperKilled.Load() || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				return
			}
		}
		if err := terminal.restore(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	// A completed process at the exact deadline is conservatively not claimed
	// as successful. No raw stderr/argv is included in wrapper diagnostics.
	if ctx.Err() != nil {
		return userClientResult(e, ctx.Err(), limited, true)
	}
	if contextExpired(ctx) {
		return userClientResult(e, context.DeadlineExceeded, limited, true)
	}
	if errors.Is(e, exec.ErrWaitDelay) {
		return errors.New("kubectl output completion unconfirmed; server outcome may be uncertain")
	}
	return e
}
