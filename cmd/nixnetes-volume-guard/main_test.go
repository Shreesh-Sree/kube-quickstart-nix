//go:build linux

package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/AlgoQX/nixnetes/internal/volumeguard"
)

// No privileged process, namespace or destructive command. The actual mapping
// parser/digest uses synthetic kernel rows. Identity/exec are recorder stubs.
func TestCleanupInvocationMappingAndIdentityGate(t *testing.T) {
	const rm = "/nix/store/fixture/bin/rm"
	const data = "/private/fixture/data"
	const uid = "0 1000 1\n1 200000 65536\n"
	const gid = "0 1001 1\n1 300000 65536\n"
	m, err := volumeguard.ActualMapping([]byte(uid), []byte(gid))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"FIXTURE=only"}
	validArgs := []string{data, rm, digest, "10", "20", "10", "30"}
	for _, tc := range []struct {
		name                                        string
		changeUID, changeGID                        string
		edit                                        func([]string) []string
		mapError, identityError, execError          bool
		want, mapCalled, identityCalled, execCalled bool
	}{
		{name: "exact", want: true, mapCalled: true, identityCalled: true, execCalled: true},
		{name: "same-workload-UID-different-range-length", changeUID: strings.Replace(uid, "65536", "65537", 1), mapCalled: true},
		{name: "same-workload-GID-different-range-length", changeGID: strings.Replace(gid, "65536", "65537", 1), mapCalled: true},
		{name: "wrong-owner", changeUID: strings.Replace(uid, "1000", "1002", 1), mapCalled: true},
		{name: "malformed-map", changeGID: "0 1001 1\n", mapCalled: true},
		{name: "map-read-error", mapError: true, mapCalled: true},
		{name: "wrong-recorded-digest", edit: func(a []string) []string { a[2] = strings.Repeat("f", 64); return a }, mapCalled: true},
		{name: "bad-rm", edit: func(a []string) []string { a[1] = "/usr/bin/rm"; return a }},
		{name: "bad-argc", edit: func(a []string) []string { return a[:6] }},
		{name: "zero-data-inode", edit: func(a []string) []string { a[4] = "0"; return a }, mapCalled: true},
		{name: "noncanonical-number", edit: func(a []string) []string { a[3] = "010"; return a }, mapCalled: true},
		{name: "identity-refusal", identityError: true, mapCalled: true, identityCalled: true},
		{name: "exec-refusal", execError: true, mapCalled: true, identityCalled: true, execCalled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string(nil), validArgs...)
			if tc.edit != nil {
				args = tc.edit(args)
			}
			u, g := uid, gid
			if tc.changeUID != "" {
				u = tc.changeUID
			}
			if tc.changeGID != "" {
				g = tc.changeGID
			}
			var order []string
			verify := func(want string) error {
				order = append(order, "map")
				if tc.mapError {
					return errors.New("fixture map unavailable")
				}
				actual, e := volumeguard.ActualMapping([]byte(u), []byte(g))
				if e != nil {
					return e
				}
				got, e := actual.Digest()
				if e != nil {
					return e
				}
				if got != want {
					return errors.New("fixture mapping changed")
				}
				return nil
			}
			check := func(target string, dd, di, vd, vi uint64) error {
				order = append(order, "identity")
				if target != data || dd != 10 || di != 20 || vd != 10 || vi != 30 {
					t.Fatal("wrong identity arguments")
				}
				if tc.identityError {
					return errors.New("fixture identity mismatch")
				}
				return nil
			}
			execute := func(bin string, argv, gotEnv []string) error {
				order = append(order, "exec")
				if bin != rm || !reflect.DeepEqual(argv, []string{rm, "--one-file-system", "-rf", "--", data}) || !reflect.DeepEqual(gotEnv, env) {
					t.Fatal("incorrect exec arguments")
				}
				if tc.execError {
					return errors.New("fixture exec unavailable")
				}
				return nil
			}
			got := cleanupInvocation(args, env, verify, check, execute)
			var wantOrder []string
			if tc.mapCalled {
				wantOrder = append(wantOrder, "map")
			}
			if tc.identityCalled {
				wantOrder = append(wantOrder, "identity")
			}
			if tc.execCalled {
				wantOrder = append(wantOrder, "exec")
			}
			if got != tc.want || !reflect.DeepEqual(order, wantOrder) {
				t.Fatalf("cleanup gate result=%v stages=%v, want=%v %v", got, order, tc.want, wantOrder)
			}
		})
	}
}
