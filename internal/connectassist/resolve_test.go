package connectassist

import (
	"fmt"
	"strings"
	"testing"
)

func fixture() Map {
	tt := []string{"Servers", "Türk Telekom"}
	nodes := []Node{
		{ID: "pam:1", Name: "PRTG Server 1", Kind: KindDesktop, Group: tt, Aliases: []string{"izleme"}, Host: "192.0.2.17", Status: "ready"},
		{ID: "pam:2", Name: "PRTG Server 2", Kind: KindDesktop, Group: tt, Status: "ready"},
		{ID: "pam:3", Name: "File Server 1", Kind: KindDesktop, Group: tt, Status: "ready"},
		{ID: "pam:4", Name: "File Server 1", Kind: KindDesktop, Group: []string{"Servers", "Test"}, Status: "ready"},
		{ID: "app:5", Name: "İK Portalı", Kind: KindWeb, Status: "ready"},
	}
	for i := 10; i < 20; i++ {
		nodes = append(nodes, Node{ID: fmt.Sprintf("pam:%d", i), Name: fmt.Sprintf("Node %d", i), Kind: KindSSH, Status: "ready"})
	}
	return Map{Nodes: nodes}
}

func names(r Result) []string {
	var out []string
	for _, m := range r.Matches {
		out = append(out, m.Node.Name)
	}
	return out
}

func TestResolveExactNameWins(t *testing.T) {
	r := Resolve("prtg server 1", fixture())
	if len(r.Matches) == 0 || r.Matches[0].Node.Name != "PRTG Server 1" || r.Matches[0].Score != 100 {
		t.Fatalf("got %+v", r.Matches)
	}
}

func TestResolvePrefixFindsBoth(t *testing.T) {
	got := names(Resolve("prtg", fixture()))
	if strings.Join(got, "|") != "PRTG Server 1|PRTG Server 2" {
		t.Fatalf("got %v", got)
	}
}

func TestResolveAlias(t *testing.T) {
	r := Resolve("izleme", fixture())
	if len(r.Matches) != 1 || r.Matches[0].Node.ID != "pam:1" || r.Matches[0].Score != 90 {
		t.Fatalf("got %+v", r.Matches)
	}
}

func TestResolveHost(t *testing.T) {
	r := Resolve("192.0.2.17", fixture())
	if len(r.Matches) != 1 || r.Matches[0].Node.ID != "pam:1" || r.Matches[0].Score != 85 {
		t.Fatalf("got %+v", r.Matches)
	}
}

func TestResolveTurkishCase(t *testing.T) {
	if got := names(Resolve("IK", fixture())); len(got) != 1 || got[0] != "İK Portalı" {
		t.Fatalf("got %v", got)
	}
}

func TestResolveSameNameTwoFolders(t *testing.T) {
	r := Resolve("file server 1", fixture())
	if len(r.Matches) != 2 {
		t.Fatalf("got %+v", r.Matches)
	}
	if strings.Join(r.Matches[0].Node.Group, "/") == strings.Join(r.Matches[1].Node.Group, "/") {
		t.Fatalf("expected different groups, got %+v", r.Matches)
	}
}

func TestResolveGroup(t *testing.T) {
	r := Resolve("türk telekom", fixture())
	if len(r.Groups) != 1 || strings.Join(r.Groups[0].Path, "/") != "Servers/Türk Telekom" || len(r.Groups[0].Members) != 3 {
		t.Fatalf("got %+v", r.Groups)
	}
}

func TestResolveCapsAtEight(t *testing.T) {
	if got := Resolve("node", fixture()); len(got.Matches) != MaxMatches || MaxMatches != 8 {
		t.Fatalf("got %d", len(got.Matches))
	}
}

func TestResolveEmptyAndPunctuation(t *testing.T) {
	for _, q := range []string{"", "   ", "!!!"} {
		if r := Resolve(q, fixture()); len(r.Matches) != 0 || len(r.Groups) != 0 {
			t.Errorf("%q: got %+v", q, r)
		}
	}
}

func TestResolveOverlongQuery(t *testing.T) {
	q := strings.Repeat("p", MaxQueryRunes+1)
	if r := Resolve(q, fixture()); len(r.Matches) != 0 || len(r.Groups) != 0 || MaxQueryRunes != 200 {
		t.Fatalf("got %+v", r)
	}
}

func TestResolveReadyFirstOnTie(t *testing.T) {
	m := Map{Nodes: []Node{
		{ID: "a", Name: "Alpha box", Status: "request_access"},
		{ID: "b", Name: "Alpha zone", Status: "ready"},
	}}
	r := Resolve("alpha", m)
	if len(r.Matches) != 2 || r.Matches[0].Node.ID != "b" || r.Matches[0].Score != 70 || r.Matches[1].Score != 70 {
		t.Fatalf("got %+v", r.Matches)
	}
}

// Two folders called Test under different parents: naming "test" must give
// both, and a place that only carries the word in a tag must not vanish
// because a folder happened to share it.
func TestResolveAmbiguousFolderReturnsEvery(t *testing.T) {
	m := Map{Nodes: []Node{
		{ID: "a", Name: "Alpha", Group: []string{"Lab", "Test"}, Status: "ready"},
		{ID: "b", Name: "Beta", Group: []string{"Servers", "Test"}, Status: "ready"},
		{ID: "c", Name: "Gamma", Aliases: []string{"test env"}, Status: "ready"},
	}}
	r := Resolve("test", m)
	var paths []string
	for _, g := range r.Groups {
		paths = append(paths, strings.Join(g.Path, "/"))
	}
	if strings.Join(paths, "|") != "Lab/Test|Servers/Test" {
		t.Fatalf("groups = %v", paths)
	}
	if got := names(r); strings.Join(got, "|") != "Gamma" {
		t.Fatalf("matches = %v, want the tagged place kept and the folders' members left to their groups", got)
	}
}
