//go:build linux

package cluster

import (
	"context"
	"errors"
	"time"
)

// A status observation must allow individually bounded checks to complete
// in sequence. The former 12s total could expire even when all checks passed
// independently on a slower workstation. The 45s budget is independent of
// up --timeout; startup retains its original caller deadline and stage caps.
// Local filesystem syscalls remain synchronous; this is a context/probe
// deadline, not a hard guarantee against a hung kernel or storage device.
const (
	statusObservationBudget = 45 * time.Second
	// Preserve the former 12s/250ms worst-case rapid-attempt count.
	statusMaxAttempts              = 48
	readinessKubeconfigRetryBudget = 2 * time.Second
	readinessClientBudget          = 8 * time.Second
	readinessHelloBudget           = 2 * time.Second
)

func statusObservationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, statusObservationBudget)
}

// These fixed stages do not disclose arbitrary kubectl responses or credentials.
// A failed API command is inconclusive, not a proof of an unhealthy cluster.
type statusStage string

const (
	statusReady      statusStage = "verified"
	statusDeadline   statusStage = "indeterminate: canceled or deadline before probe"
	statusAPIPort    statusStage = "not ready: API loopback listener absent"
	statusDemoPort   statusStage = "not ready: Hello loopback listener absent"
	statusKubeconfig statusStage = "indeterminate: private kubeconfig availability"
	statusAPI        statusStage = "indeterminate: API readyz"
	statusNodes      statusStage = "indeterminate: node readiness"
	statusRollout    statusStage = "indeterminate: Hello rollout"
	statusPersistent statusStage = "indeterminate: persistent readiness"
	statusHello      statusStage = "indeterminate: Hello HTTP verification"
	statusGeneration statusStage = "indeterminate: final generation verification"
	statusListeners  statusStage = "listener validation"
)

// Preserve stage and distinguish an exhausted aggregate budget from a
// positive missing-listener observation. Never print raw command output.
func statusObservationOutcome(ctx context.Context, stage statusStage) string {
	if stage == statusAPIPort || stage == statusDemoPort {
		return string(stage)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return string(stage) + " (observation canceled)"
	}
	if contextExpired(ctx) {
		return string(stage) + " (observation deadline exceeded)"
	}
	return string(stage)
}

// inspectRunningStatus does not modify lifecycle state, stop a generation or
// establish readiness from cached success. Retry only inconclusive observations
// within the caller's existing budget. Each retry must reprove the recorded
// generation before running another probe; a final proof remains mandatory.
// The production probe retains the established validated private kubeconfig
// refresh; no additional credential authority or fallback is introduced.
func inspectRunningStatus(ctx context.Context, api, demo int,
	listener func(int) (bool, error),
	probe func(context.Context, func(statusStage)) (bool, error),
	hello func(context.Context, int) bool,
	verify func(context.Context) error,
	interval time.Duration,
) (statusStage, error) {
	return inspectRunningStatusWithRetry(ctx, api, demo, listener, probe, hello, verify, func(ctx context.Context) error { return statusPause(ctx, interval) })
}

func inspectRunningStatusWithRetry(ctx context.Context, api, demo int,
	listener func(int) (bool, error), probe func(context.Context, func(statusStage)) (bool, error),
	hello func(context.Context, int) bool, verify func(context.Context) error, retry func(context.Context) error,
) (statusStage, error) {
	stage := statusDeadline
	for attempt := 1; attempt <= statusMaxAttempts && !contextExpired(ctx); attempt++ {
		// No retries after an exact-generation/cap refusal.
		if err := verify(ctx); err != nil {
			if contextExpired(ctx) && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return statusGeneration, nil
			}
			return statusGeneration, err
		}
		a, err := listener(api)
		if err != nil {
			return statusListeners, err
		}
		d, err := listener(demo)
		if err != nil {
			return statusListeners, err
		}
		if !a {
			return statusAPIPort, nil
		}
		if !d {
			return statusDemoPort, nil
		}
		stage = statusKubeconfig
		ok, err := probe(ctx, func(s statusStage) { stage = s })
		if err != nil {
			return stage, err
		}
		if ok && !contextExpired(ctx) {
			stage = statusHello
			if hello(ctx, demo) && !contextExpired(ctx) {
				if err := verify(ctx); err != nil {
					if contextExpired(ctx) && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
						return statusGeneration, nil
					}
					return statusGeneration, err
				}
				if !contextExpired(ctx) {
					return statusReady, nil
				}
				stage = statusGeneration
			}
		}
		if attempt == statusMaxAttempts && !contextExpired(ctx) {
			return statusStage(string(stage) + " (observation retry limit reached)"), nil
		}
		if err := retry(ctx); err != nil {
			if contextExpired(ctx) && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return stage, nil
			}
			return statusGeneration, err
		}
	}
	return stage, nil
}
