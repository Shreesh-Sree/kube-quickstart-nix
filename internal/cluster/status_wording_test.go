//go:build linux && amd64

package cluster

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exercise the exact final status reporting branch with real private fixture
// files and the production local cutoff validation. No real service manager,
// credential minting, cluster request, or purge operation is executed.
func TestReadyStatusLearnerLocalCutoffAndRetainedWorkload(t *testing.T) {
	for _, mode := range []string{"valid", "expired", "missing", "malformed", "wrong-generation", "stock"} {
		t.Run(mode, func(t *testing.T) {
			l, s := failedLearnerFixture(t)
			now := time.Now().UTC()
			issued := now
			if mode == "expired" {
				issued = now.Add(-30 * time.Minute)
			}
			expiry := issued.Add(15 * time.Minute)
			if mode == "valid" || mode == "expired" || mode == "wrong-generation" {
				// Construct a canonical synthetic learner credential with the
				// same shape and exact generation binding as production.
				raw, err := learnerKubeconfig(fixture(t, s.APIPort), s.APIPort, "fake.test.token", issued, expiry, learnerSubject, []string{"system:serviceaccounts", "system:serviceaccounts:" + learnerNamespace, "system:authenticated"})
				if err != nil {
					t.Fatal(err)
				}
				g := generationOf(l.root, l.name, s)
				if mode == "wrong-generation" {
					g.invocation = strings.Repeat("c", 32)
				}
				body, err := learnerCredentialBytes(raw, s.APIPort, g, issued, expiry)
				if err != nil {
					t.Fatal(err)
				}
				if err = writePrivate(l.path(learnerCredentialName), body); err != nil {
					t.Fatal(err)
				}
			} else if mode == "missing" {
				if err := os.Remove(l.path(learnerCredentialName)); err != nil {
					t.Fatal(err)
				}
			} else if mode == "stock" {
				s.Schema, s.Learner = schema, false
				if err := l.save(s); err != nil {
					t.Fatal(err)
				}
			}
			// Snapshot complete synthetic owned tree including sensitive canaries;
			// compare in memory, never print credential bytes.
			snapshot := func() map[string]string {
				t.Helper()
				result := map[string]string{}
				err := filepath.WalkDir(l.dir, func(path string, d fs.DirEntry, e error) error {
					if e != nil {
						return e
					}
					r, e := filepath.Rel(l.dir, path)
					if e != nil {
						return e
					}
					info, e := d.Info()
					if e != nil {
						return e
					}
					if d.IsDir() {
						result[r] = info.Mode().String()
						return nil
					}
					b, e := os.ReadFile(path)
					if e != nil {
						return e
					}
					result[r] = info.Mode().String() + "\x00" + string(b)
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			before := snapshot()
			var out bytes.Buffer
			err := reportReadyStatus(l, s, &out)
			wantReady := fmt.Sprintf("%s: ready (%s); hello http://127.0.0.1:%d/\n", s.Name, s.Runtime, s.DemoPort)
			switch mode {
			case "valid":
				want := wantReady + fmt.Sprintf("learner CLI local cutoff: %s (server-reported expiry; not a bearer revocation guarantee)\n", expiry.Format(time.RFC3339Nano))
				if err != nil || out.String() != want {
					t.Fatalf("valid learner status lost exact local-cutoff disclosure: error=%v, output matched=%v", err, out.String() == want)
				}
			case "stock":
				if err != nil || out.String() != wantReady {
					t.Fatal("stock ready status changed or unexpectedly required learner credential")
				}
			default:
				const want = "running; learner credential unavailable or past local cutoff; renewal unsupported; workload retained; no automatic purge"
				if err == nil || err.Error() != want || out.Len() != 0 {
					t.Fatal("unavailable learner status lost retained-workload / no automatic purge disclosure or printed false ready")
				}
			}
			if !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("report-only status changed synthetic state or its retained credentials/data")
			}
		})
	}
}
