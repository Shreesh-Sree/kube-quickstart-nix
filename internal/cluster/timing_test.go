//go:build linux

package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func assertTimingMessages(t *testing.T, raw string, want []phaseMarker) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	got := []phaseMarker{}
	last := int64(0)
	for _, line := range lines {
		var m map[string]json.RawMessage
		if e := json.Unmarshal([]byte(line), &m); e != nil {
			t.Fatal(e)
		}
		if len(m) != 3 || m["elapsed_ms"] == nil || m["source"] == nil || m["message"] == nil {
			t.Fatal("unexpected marker envelope")
		}
		var event timingEvent
		if e := json.Unmarshal([]byte(line), &event); e != nil {
			t.Fatal(e)
		}
		if event.Source != "marker" || event.ElapsedMS < last {
			t.Fatal("invalid marker", event)
		}
		last = event.ElapsedMS
		got = append(got, event.Message)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("messages=%v, want %v", got, want)
	}
}

func TestPhaseTimingRedactedMonotonicAndBuffered(t *testing.T) {
	var output bytes.Buffer
	p := newPhaseTiming(&output)
	now := p.start
	p.now = func() time.Time { return now }
	p.mark(markerUpStart)
	now = now.Add(10 * time.Millisecond)
	p.mark(markerPreflightDone)
	p.mark(markerPreflightDone)
	p.mark(phaseMarker("secret-path-sentinel"))
	now = now.Add(-time.Millisecond) // synthetic clock regression cannot yield a negative delta.
	p.mark(markerArchivePrepareDone)
	if output.Len() != 0 {
		t.Fatal("marker I/O occurred before terminal return")
	}
	p.finish(errors.New("raw credential sentinel"))
	p.finish(nil)
	p.mark(markerHelloHTTP)
	assertTimingMessages(t, output.String(), []phaseMarker{markerUpStart, markerPreflightDone, markerArchivePrepareDone, markerUpFailure})
	if strings.Contains(output.String(), "sentinel") {
		t.Fatal("marker disclosed input")
	}
}

func TestTimingSuccessRequiresHelloEvidence(t *testing.T) {
	var output bytes.Buffer
	p := newPhaseTiming(&output)
	p.mark(markerUpStart)
	p.finish(nil)
	assertTimingMessages(t, output.String(), []phaseMarker{markerUpStart, markerUpFailure})
}

func TestTimingOptInPreflightFailure(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var trace bytes.Buffer
		t.Setenv("NIXNETES_SYSTEMCTL", "")
		t.Setenv("NIXNETES_BACKEND", "outer-stock-experimental")
		args := []string{"up", "--state-dir", filepath.Join(t.TempDir(), "state")}
		if enabled {
			args = append(args, "--timing")
		}
		if e := Run(args, io.Discard, &trace); e == nil {
			t.Fatal("expected refusal before preflight")
		}
		if enabled {
			assertTimingMessages(t, trace.String(), []phaseMarker{markerUpStart, markerUpFailure})
		} else if trace.Len() != 0 {
			t.Fatal("default CLI emitted timing")
		}
	}
	var errout bytes.Buffer
	if _, _, e := parse("status", []string{"--timing"}, &errout); e == nil {
		t.Fatal("timing flag accepted on unsupported command")
	}
}
