//go:build linux

package volumeguard

import (
	"os"
	"strings"
	"testing"
)

func TestPersistentExpectedSubID(t *testing.T) {
	valid, err := ExpectedSubID([]byte("other:100000:65536\nowner:200000:65536\n"), "owner", "1000", 1000)
	if err != nil || valid != (IDMap{1000, 200000, 65536}) {
		t.Fatal("single allocation refused", err)
	}
	if numeric, err := ExpectedSubID([]byte("1000:200000:65536\n"), "owner", "1000", 1000); err != nil || numeric != valid {
		t.Fatal("numeric owner refused", err)
	}
	for _, bad := range []string{
		"owner:200000:998\n", "owner:500:1000\n", "owner:0:65536\n",
		"owner:4294967000:1000\n", "owner:0200000:65536\n", "owner:foo:65536\n",
		"owner:200000:65536\nowner:300000:65536\n",
		"owner:200000:65536\n1000:300000:65536\n",
		"owner:200000:65536:extra\n", "different:200000:65536\n",
	} {
		if _, err = ExpectedSubID([]byte(bad), "owner", "1000", 1000); err == nil {
			t.Fatalf("accepted unsupported mapping %q", bad)
		}
	}
}

func TestPersistentKernelMapping(t *testing.T) {
	expect := Mapping{UID: IDMap{1000, 200000, 65536}, GID: IDMap{1001, 300000, 65536}}
	actual, err := ActualMapping([]byte("         0       1000          1\n         1     200000      65536\n"),
		[]byte("0 1001 1\n1 300000 65536\n"))
	if err != nil || actual != expect {
		t.Fatal("canonical maps declined", err)
	}
	a, _ := expect.Digest()
	b, _ := actual.Digest()
	if a != b || len(a) != 64 {
		t.Fatal("canonical digest mismatch")
	}
	uid, gid, err := actual.WorkloadIDs()
	if err != nil || uid != 200998 || gid != 300998 {
		t.Fatal("ID999 translation mismatch")
	}
	other := actual
	other.GID.Start++
	c, _ := other.Digest()
	if a == c {
		t.Fatal("wrong GID allocation same digest")
	}
	for _, bad := range []string{
		"0 0 1\n1 200000 65536\n", "0 1000 1\n1 200000 998\n",
		"0 1000 1\n1 200000 65536\n65537 300000 10\n",
		"1 200000 65536\n0 1000 1\n", "0 1000 2\n1 200000 65536\n",
		"0 1000 1\n2 200000 65536\n", "0 1000 1\n1 1000 65536\n",
		"0 1000 1\n1 200000 65536\nextra", "0 1000 1\n",
	} {
		if _, err := ActualMapping([]byte("0 1000 1\n1 200000 65536\n"), []byte(bad)); err == nil {
			t.Fatalf("accepted unsupported actual GID map %q", bad)
		}
	}
	if err = VerifyCurrentMapping(strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted fake persistent map digest")
	}
}

func TestPersistentVolatileMagic(t *testing.T) {
	for _, magic := range []uint64{0x01021994, 0x858458f6} {
		if !volatileFS(magic) {
			t.Fatal("volatile filesystem accepted")
		}
	}
	for _, magic := range []uint64{0xef53, 0x58465342, 0x9123683e} {
		if volatileFS(magic) {
			t.Fatal("nonvolatile candidate incorrectly classified")
		}
	}
	// A closed descriptor must fail closed without any filesystem mutation.
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if CheckBacking(f) == nil {
		t.Fatal("unavailable filesystem accepted")
	}
}
