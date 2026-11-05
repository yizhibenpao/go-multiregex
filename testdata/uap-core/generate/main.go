package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"
	"unicode/utf8"
)

type rule struct{ Pattern, Flags string }
type span struct {
	RuleID     uint32
	Start, End int64
}
type sample struct {
	Input string
	Want  []span
}
type group struct {
	Name  string
	Rules []rule
	Cases []sample
}
type output struct {
	Commit string
	Files  map[string]string
	Groups []group
}

type reference struct {
	full     *regexp.Regexp
	exprs    []string
	single   []*regexp.Regexp
	compiled int
}

func withoutCaptures(ast *syntax.Regexp) *syntax.Regexp {
	if ast.Op == syntax.OpCapture {
		return withoutCaptures(ast.Sub[0])
	}
	for i, sub := range ast.Sub {
		ast.Sub[i] = withoutCaptures(sub)
	}
	return ast
}

func newReference(rules []rule) *reference {
	r := &reference{}
	var parts []string
	for _, item := range rules {
		expr := item.Pattern
		if item.Flags == "i" {
			expr = "(?i:" + expr + ")"
		}
		single, err := regexp.Compile(expr)
		check(err)
		ast, err := syntax.Parse(expr, syntax.Perl)
		check(err)
		r.single = append(r.single, single)
		r.exprs = append(r.exprs, expr)
		// Go's FindAllStringIndex still requests every compiled capture
		// internally. No backreferences exist here, so removing capture
		// instructions preserves the complete selected interval language.
		parts = append(parts, "(?:"+withoutCaptures(ast).String()+")")
	}
	var err error
	r.full, err = regexp.Compile(strings.Join(parts, "|"))
	check(err)
	return r
}

func (r *reference) matches(text string) []span {
	var result []span
	for _, interval := range r.full.FindAllStringIndex(text, -1) {
		origin := utf8.RuneCountInString(text[:interval[0]])
		found := false
		for id, expr := range r.exprs {
			index := r.single[id].FindStringIndex(text)
			if index == nil || index[0] > interval[0] {
				continue
			}
			if index[0] < interval[0] {
				// Consume the original prefix, not a sliced input. Anchors
				// and word boundaries still see the original text context.
				re, err := regexp.Compile(fmt.Sprintf(`\A(?s:.{%d})(?:%s)`, origin, expr))
				check(err)
				r.compiled++
				index = re.FindStringIndex(text)
			}
			if index != nil {
				if index[1] != interval[1] {
					panic("first source branch disagrees with complete Go alternation endpoint")
				}
				result = append(result, span{uint32(id + 1), int64(interval[0]), int64(interval[1])})
				found = true
				break
			}
		}
		if !found {
			panic("Go reference match has no selected source branch")
		}
	}
	return result
}

func main() {
	if len(os.Args) != 3 {
		panic("usage: generate SOURCE_JSON OUTPUT_JSON")
	}
	raw, err := os.ReadFile(os.Args[1])
	check(err)
	var source struct {
		Commit string
		Files  map[string]string
		Groups []struct {
			Name  string
			Rules []rule
			Cases []string
		}
	}
	check(json.Unmarshal(raw, &source))
	result := output{Commit: source.Commit, Files: source.Files}
	for _, g := range source.Groups {
		start := time.Now()
		fmt.Printf("REFERENCE_START group=%s rules=%d cases=%d\n", g.Name, len(g.Rules), len(g.Cases))
		re := newReference(g.Rules)
		target := group{Name: g.Name, Rules: g.Rules}
		hits, empty := 0, 0
		for i, text := range g.Cases {
			record := sample{Input: text, Want: re.matches(text)}
			hits += len(record.Want)
			if len(record.Want) == 0 {
				empty++
			}
			target.Cases = append(target.Cases, record)
			if (i+1)%2000 == 0 {
				fmt.Printf("REFERENCE group=%s completed=%d/%d elapsed=%v\n", g.Name, i+1, len(g.Cases), time.Since(start))
			}
		}
		result.Groups = append(result.Groups, target)
		fmt.Printf("REFERENCE group=%s rules=%d cases=%d matches=%d no_match_inputs=%d anchored_confirmations=%d elapsed=%v\n",
			g.Name, len(g.Rules), len(g.Cases), hits, empty, re.compiled, time.Since(start))
	}
	path := os.Args[2]
	f, err := os.Create(path)
	check(err)
	encoder := json.NewEncoder(f)
	encoder.SetEscapeHTML(false)
	check(encoder.Encode(result))
	check(f.Close())
	bytes, err := os.ReadFile(path)
	check(err)
	fmt.Printf("CORPUS bytes=%d sha256=%x\n", len(bytes), sha256.Sum256(bytes))
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
