package main

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestFullContextBranchIdentification(t *testing.T) {
	for _, expressions := range [][]string{
		{`x.*z|x`, `b+`},
		{`ab`, `^c`, `\bc`, `c$`},
		{`a`, `\Ab`, `b*`},
		{`界`, `\bé`, `é+`, `(?i:a)`},
		{`a*?`, `a+`, `(?m:^b$)`},
		{`(?:a(b+))*`, `b`, `(?s:.)$`},
	} {
		var rules []rule
		var parts []string
		var captures []int
		next := 1
		for _, expr := range expressions {
			rules = append(rules, rule{Pattern: expr})
			parts = append(parts, "("+expr+")")
			captures = append(captures, next)
			next += regexp.MustCompile(expr).NumSubexp() + 1
		}
		full := regexp.MustCompile(strings.Join(parts, "|"))
		re := newReference(rules)
		for _, text := range []string{"", "xbbb", "ab c", "ab", "界abéé", "aab\nb\n", "bbb"} {
			var want []span
			for _, index := range full.FindAllStringSubmatchIndex(text, -1) {
				for id, capture := range captures {
					if index[2*capture] >= 0 {
						want = append(want, span{uint32(id + 1), int64(index[0]), int64(index[1])})
						break
					}
				}
			}
			if got := re.matches(text); !reflect.DeepEqual(got, want) {
				t.Fatalf("expressions=%v text=%q got=%v want=%v", expressions, text, got, want)
			}
		}
	}
}
