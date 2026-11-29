package connectassist

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// MaxMatches is how many places one question returns.
const MaxMatches = 8

// MaxQueryRunes is the longest question that is looked at at all.
const MaxQueryRunes = 200

// Match is one place that answers the question, and how well.
type Match struct {
	Node  Node `json:"node"`
	Score int  `json:"score"`
}

// Group is a folder the question named: every place under it.
type Group struct {
	Path    []string `json:"path"`
	Members []Node   `json:"members"`
}

// Result is the answer to one question. Groups holds every folder the
// question names: two folders called Test under different parents are both
// meant until the person says which.
type Result struct {
	Matches []Match
	Groups  []Group
}

// Scores, highest first. A place that matches only through its folder's words
// scores scoreAny; when the question named that folder outright the folder is
// the answer, and its members are left out of the list so they do not crowd
// it. A place outside those folders keeps its match.
const (
	scoreExact  = 100
	scoreAlias  = 90
	scoreHost   = 85
	scorePrefix = 70
	scoreWords  = 60
	scoreAny    = 40
)

// Resolve finds the places on m that the question means.
func Resolve(query string, m Map) Result {
	if utf8.RuneCountInString(query) > MaxQueryRunes {
		return Result{}
	}
	q := Fold(query)
	if q == "" {
		return Result{}
	}
	qWords := strings.Fields(q)
	rawHost := strings.ToLower(strings.TrimSpace(query))

	var res Result
	res.Groups = groupsNamed(q, m)
	inGroup := map[string]bool{}
	for _, g := range res.Groups {
		for _, n := range g.Members {
			inGroup[n.ID] = true
		}
	}

	for _, n := range m.Nodes {
		s := score(n, q, qWords, rawHost)
		if s == 0 || (s == scoreAny && inGroup[n.ID]) {
			continue
		}
		res.Matches = append(res.Matches, Match{Node: n, Score: s})
	}
	sort.SliceStable(res.Matches, func(i, j int) bool {
		a, b := res.Matches[i], res.Matches[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if (a.Node.Status == "ready") != (b.Node.Status == "ready") {
			return a.Node.Status == "ready"
		}
		if a.Node.Name != b.Node.Name {
			return a.Node.Name < b.Node.Name
		}
		return strings.Join(a.Node.Group, "\x00") < strings.Join(b.Node.Group, "\x00")
	})
	if len(res.Matches) > MaxMatches {
		res.Matches = res.Matches[:MaxMatches]
	}
	return res
}

func score(n Node, q string, qWords []string, rawHost string) int {
	name := Fold(n.Name)
	switch {
	case name == q:
		return scoreExact
	case containsFolded(n.Aliases, q):
		return scoreAlias
	case n.Host != "" && strings.ToLower(n.Host) == rawHost:
		return scoreHost
	case strings.HasPrefix(name, q):
		return scorePrefix
	}
	nameWords := strings.Fields(name)
	if everyPrefixes(qWords, nameWords) {
		return scoreWords
	}
	all := append([]string{}, nameWords...)
	for _, a := range n.Aliases {
		all = append(all, strings.Fields(Fold(a))...)
	}
	for _, g := range n.Group {
		all = append(all, strings.Fields(Fold(g))...)
	}
	if everyPrefixes(qWords, all) {
		return scoreAny
	}
	return 0
}

func containsFolded(list []string, q string) bool {
	for _, s := range list {
		if Fold(s) == q {
			return true
		}
	}
	return false
}

// everyPrefixes says whether each question word begins some word of words.
func everyPrefixes(qWords, words []string) bool {
	for _, qw := range qWords {
		found := false
		for _, w := range words {
			if strings.HasPrefix(w, qw) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// groupsNamed returns every folder the question names, by its own name or by
// its whole path, each with the places under it, in path order.
func groupsNamed(q string, m Map) []Group {
	found := map[string][]string{}
	for _, n := range m.Nodes {
		for i := range n.Group {
			p := n.Group[:i+1]
			if Fold(p[i]) == q || Fold(strings.Join(p, " ")) == q {
				found[strings.Join(p, "\x00")] = append([]string{}, p...)
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Group, 0, len(keys))
	for _, k := range keys {
		g := Group{Path: found[k]}
		for _, n := range m.Nodes {
			if len(n.Group) >= len(g.Path) && equalPath(n.Group[:len(g.Path)], g.Path) {
				g.Members = append(g.Members, n)
			}
		}
		out = append(out, g)
	}
	return out
}

func equalPath(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
