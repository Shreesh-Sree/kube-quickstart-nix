//go:build linux

package cluster

import (
	"encoding/json"
	"io"
	"time"
)

// Marker schema matches the private laboratory parser. No user-controlled
// strings, wall clock, resource identity, file paths or raw log contents.
type phaseMarker string

const (
	markerUpStart            phaseMarker = "up_start"
	markerPreflightDone      phaseMarker = "preflight_done"
	markerArchivePrepareDone phaseMarker = "archive_prepare_done"
	markerUnitLaunchObserved phaseMarker = "unit_launch_observed"
	markerAPIReady           phaseMarker = "api_ready"
	markerNodeReady          phaseMarker = "node_ready"
	markerRolloutReady       phaseMarker = "hello_rollout_ready"
	markerHelloHTTP          phaseMarker = "hello_http_ok"
	markerUpSuccess          phaseMarker = "up_success"
	markerUpFailure          phaseMarker = "up_failure"
)

type timingEvent struct {
	ElapsedMS int64       `json:"elapsed_ms"`
	Source    string      `json:"source"`
	Message   phaseMarker `json:"message"`
}

type phaseTiming struct {
	start    time.Time
	now      func() time.Time
	out      io.Writer
	seen     map[phaseMarker]bool
	lastMS   int64
	events   []timingEvent
	finished bool
}

func newPhaseTiming(out io.Writer) *phaseTiming {
	if out == nil {
		return nil
	}
	return &phaseTiming{start: time.Now(), now: time.Now, out: out, seen: map[phaseMarker]bool{}, events: make([]timingEvent, 0, 10)}
}

// Only the up control goroutine calls mark. Nil is the default no-op.
// Buffer at most ten fixed markers, with no I/O inside readiness or
// cleanup. Flush on terminal return after the lock is released. A killed
// process or failed writer can yield an incomplete trace, not success.
func (p *phaseTiming) mark(message phaseMarker) {
	if p == nil || p.finished || p.seen[message] {
		return
	}
	switch message {
	case markerUpStart, markerPreflightDone, markerArchivePrepareDone, markerUnitLaunchObserved, markerAPIReady, markerNodeReady, markerRolloutReady, markerHelloHTTP, markerUpSuccess, markerUpFailure:
	default:
		return
	}
	elapsed := p.now().Sub(p.start).Milliseconds()
	if message == markerUpStart {
		elapsed = 0
	}
	if elapsed < p.lastMS {
		elapsed = p.lastMS
	}
	p.lastMS = elapsed
	p.seen[message] = true
	p.events = append(p.events, timingEvent{ElapsedMS: elapsed, Source: "marker", Message: message})
}
func (p *phaseTiming) finish(result error) {
	if p == nil || p.finished {
		return
	}
	if result != nil || !p.seen[markerHelloHTTP] {
		p.mark(markerUpFailure)
	} else {
		p.mark(markerUpSuccess)
	}
	p.finished = true
	encoder := json.NewEncoder(p.out)
	for _, event := range p.events {
		if encoder.Encode(event) != nil {
			break
		}
	}
}
