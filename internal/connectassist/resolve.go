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

// Result is the answer to one question.
type Result struct {
	Matches []Match
	Group   *Group
}

// Scores, highest first. A place matching only by its folder's words scores
// scoreWords; when the question named that folder outright, the folder is the
// answer and those matches are left out so the members do not crowd the list.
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
	res.Group = groupNamed(q, m)

	for _, n := range m.Nodes {
		s := score(n, q, qWords, rawHost)
		if s == 0 || (res.Group != nil && s == scoreAny) {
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

// groupNamed returns the folder the question names, by its own name or by its
// whole path, with every place under it.
func groupNamed(q string, m Map) *Group {
	var path []string
	for _, n := range m.Nodes {
		if len(n.Group) == 0 {
			continue
		}
		for i := range n.Group {
			p := n.Group[:i+1]
			if Fold(p[i]) == q || Fold(strings.Join(p, " ")) == q {
				path = append([]string{}, p...)
				break
			}
		}
		if path != nil {
			break
		}
	}
	if path == nil {
		return nil
	}
	g := &Group{Path: path}
	for _, n := range m.Nodes {
		if len(n.Group) >= len(path) && equalPath(n.Group[:len(path)], path) {
			g.Members = append(g.Members, n)
		}
	}
	return g
}

func equalPath(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
