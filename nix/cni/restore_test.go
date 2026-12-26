package utils

import (
	"strings"
	"testing"
)

func TestPrivateChain(t *testing.T) {
	id := "nucleus-" + strings.Repeat("a", 64)
	format := func(id, addr, comment string) string {
		return transaction(id, "nat", "CNI-123", "POSTROUTING",
			[][]string{{"-j", "MASQUERADE"}},
			[][]string{{"-s", addr, "-j", "CNI-123", "-m", "comment", "--comment", comment}}, nil)
	}
	ip := "10.2.0.1"
	want := "*nat\n-N CNI-123\n-A CNI-123 -j MASQUERADE\n-A POSTROUTING -s 10.2.0.1 -j CNI-123 -m comment --comment \"name: \\\"bridge\\\"\"\nCOMMIT\n"
	if got := format(id, ip, "name: \"bridge\""); got != want {
		t.Fatal(got)
	}
	for _, bad := range []string{"", "a\nCOMMIT", "a\rb", "a\\b", "a\tb", "a\x00b"} {
		if format(id, ip, bad) != "" || format(id, bad, "bridge") != "" || format(bad, ip, "bridge") != "" {
			t.Fatalf("unexpected batch for %q", bad)
		}
	}
}

func TestGuardedForward(t *testing.T) {
	id := "nucleus-" + strings.Repeat("a", 64)
	rules := [][]string{{"-s", "10.0.0.2/32", "-j", "ACCEPT"}}
	guard := RuleCheck{"FORWARD", []string{"-m", "comment", "--comment", "CNI (a|b)", "-j", "CNI-ISOLATION-STAGE-1"}}
	build := func(checks ...RuleCheck) string {
		return transaction(id, "filter", "CNI-FORWARD", "", rules, nil, checks)
	}
	want := "*filter\n-C FORWARD -m comment --comment \"CNI (a|b)\" -j CNI-ISOLATION-STAGE-1\n-A CNI-FORWARD -s 10.0.0.2/32 -j ACCEPT\nCOMMIT\n"
	if got := build(guard); got != want {
		t.Fatal(got)
	}
	if build() != "" || build(guard, RuleCheck{"INPUT\nCOMMIT", guard.Args}) != "" {
		t.Fatal("accepted missing or unsafe guard")
	}
	guard.Args[3] = "unsafe\nCOMMIT"
	if build(guard) != "" {
		t.Fatal("accepted multiline comment")
	}
}
