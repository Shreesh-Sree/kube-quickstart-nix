package cluster

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestLearnerWiringFlagsSchemaAndClientPaths(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		cmd                    string
		args                   []string
		wantLearner, wantAdmin bool
		wantErr                bool
	}{
		{"up", []string{"--experimental-learner"}, true, false, false},
		{"up", nil, false, false, false},
		{"up", []string{"--trusted-admin"}, false, false, true},
		{"kubectl", []string{"--trusted-admin", "--", "get", "pods"}, false, true, false},
		{"kubeconfig", []string{"--trusted-admin"}, false, true, false},
		{"kubectl", []string{"--experimental-learner"}, false, false, true},
	} {
		o, _, e := parse(tc.cmd, append([]string{"--state-dir", "/home/fixture/nixnetes"}, tc.args...), io.Discard)
		if (e != nil) != tc.wantErr || !tc.wantErr && (o.learner != tc.wantLearner || o.trustedAdmin != tc.wantAdmin) {
			t.Fatalf("flag scope failed: %v %v", tc, e)
		}
	}
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	l := &location{root: root, dir: root, name: "learner"}
	s := &State{Schema: schema, Name: "learner", Runtime: "1.35.10+k3s1", Client: "/nix/store/fake/bin/kubectl", Launcher: "/nix/store/fake/launcher", Backend: "outer-stock-experimental", APIPort: 16443, DemoPort: 18080, Memory: 2048, Cores: 2, Token: strings.Repeat("a", 32), PIDLimits: &defaultPIDLimits}
	for _, tc := range []struct {
		schema      int
		learner, ok bool
	}{{schema, false, true}, {schema, true, false}, {learnerSchema, true, true}, {learnerSchema, false, false}} {
		s.Schema = tc.schema
		s.Learner = tc.learner
		if e := l.save(s); e != nil {
			t.Fatal(e)
		}
		_, e := l.read()
		if (e == nil) != tc.ok {
			t.Fatalf("schema mismatch %v %v", tc, e)
		}
	}
	s.Schema = schema
	s.Learner = false
	stock := serverArgs(l, s, "/private/rk")
	s.Schema = learnerSchema
	s.Learner = true
	learner := serverArgs(l, s, "/private/rk")
	if len(stock) != 9 || len(learner) != 11 || learner[9] != "learner" || learner[10] != "2048" || strings.Join(stock, " ") != strings.Join(learner[:9], " ") {
		t.Fatal("stock launch arguments changed")
	}
	oldArg := strings.Join(l.clientArgs(s, "get", "pods"), " ")
	newArg := strings.Join(l.learnerClientArgs("get", "pods"), " ")
	if !strings.Contains(oldArg, "/kubeconfig.json") || strings.Contains(newArg, "/kubeconfig.json") || !strings.Contains(newArg, "/learner-kubeconfig.json") || !strings.Contains(newArg, "/learner-client-home/cache") {
		t.Fatal("credential/cache separation failed")
	}
	for _, args := range [][]string{{"get", "pods", "--as=system:admin"}, {"get", "pods", "--namespace=kube-system"}, {"get", "pods", "-A"}, {"exec", "pod"}, {"proxy"}} {
		if validateLearnerClientArgs(args) == nil {
			t.Fatal("learner override permitted")
		}
	}
	if validateLearnerClientArgs([]string{"get", "pods"}) != nil {
		t.Fatal("learner normal command refused")
	}
}

func TestLearnerMaskStatePath(t *testing.T) {
	for _, path := range []string{"/run", "/run/user/123/nixnetes", "/tmp", "/tmp/nixnetes", "/var", "/var/lib/nixnetes", "/var/tmp/nixnetes", "/home/../tmp/nixnetes"} {
		if _, _, err := parse("up", []string{"--experimental-learner", "--state-dir", path}, io.Discard); err == nil {
			t.Fatalf("masked state accepted: %s", path)
		}
	}
	for _, path := range []string{"/home/fixture/nixnetes", "/tmp-other/nixnetes", "/various/nixnetes"} {
		if _, _, err := parse("up", []string{"--experimental-learner", "--state-dir", path}, io.Discard); err != nil {
			t.Fatalf("unmasked state rejected: %s: %v", path, err)
		}
	}
	if _, _, err := parse("up", []string{"--state-dir", "/tmp/nixnetes"}, io.Discard); err != nil {
		t.Fatal("stock state policy changed")
	}
}
