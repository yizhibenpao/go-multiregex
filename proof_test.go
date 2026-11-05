package acregexp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"testing"
	"unicode/utf8"
)

func TestProofBudgetCancellation(t *testing.T) {
	states, start, utf8Mode, err := proofNFA(`(?:foo|foobar).*bar`, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	budget := literalProofBudget{
		left: defaultMaxProofStates,
		ctx:  ctx,
	}
	proof := proveRequiredLiteral(states, start, Literal("bar"), utf8Mode, &budget)
	if proof.Status != LiteralProofLimit || !budget.canceled {
		t.Fatalf("canceled proof did not stop promptly: proof=%+v budget=%+v", proof, budget)
	}
	if budget.left != defaultMaxProofStates {
		t.Fatalf("canceled proof consumed budget: left=%d", budget.left)
	}
}

func proofNFA(expr string, mode InputMode) ([]nfaState, int, bool, error) {
	flags := FlagAllowEmpty
	if mode == UTF8Mode {
		flags |= FlagUTF8
	}
	rx, flags, special, err := preparePattern(expr, flags)
	if err != nil {
		return nil, 0, false, err
	}
	if estimateStates(rx, 4096, special) > 4096 {
		return nil, 0, false, fmt.Errorf("proof test NFA exceeds 4096 states")
	}
	compiler := nfaCompiler{special: special, unicodeWord: flags&FlagUCP != 0}
	part, err := compiler.compile(rx)
	if err != nil {
		return nil, 0, false, err
	}
	accept := compiler.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1})
	compiler.patch(part.outs, accept)
	return compiler.states, part.start, flags&FlagUTF8 != 0, nil
}

func TestRequiredLiteralProduct(t *testing.T) {
	for _, tc := range []struct {
		expr, literal string
		mode          InputMode
		want          LiteralProofStatus
	}{
		{`foo.*bar`, "foo", ByteMode, LiteralProven},
		{`foo.*bar`, "bar", ByteMode, LiteralProven},
		{`foo.*bar`, "foobar", ByteMode, LiteralUnproven},
		{`.*foo`, "foo", ByteMode, LiteralProven},
		{`(ab|a)b`, "ab", ByteMode, LiteralProven},
		{`(ab|a)b`, "abb", ByteMode, LiteralUnproven},
		{`a{2,4}x`, "aa", ByteMode, LiteralProven},
		{`a{2,4}x`, "x", ByteMode, LiteralProven},
		{`a{2,4}x`, "aax", ByteMode, LiteralProven},
		{`a{2,4}x`, "aaa", ByteMode, LiteralUnproven},
		{`a?bc`, "bc", ByteMode, LiteralProven},
		{`a?bc`, "abc", ByteMode, LiteralUnproven},
		{`(foo|bar)baz`, "baz", ByteMode, LiteralProven},
		{`(foo|bar)baz`, "foo", ByteMode, LiteralUnproven},
		{`(?:a|b)*abb`, "abb", ByteMode, LiteralProven},
		{`(?:a|b)*abb`, "ababb", ByteMode, LiteralUnproven},
		{`a*`, "a", ByteMode, LiteralUnproven},
		{``, "a", ByteMode, LiteralUnproven},
		{`a`, "", ByteMode, LiteralUnproven},
		{`[^\x00-\xff]`, "anything", ByteMode, LiteralProven},
		{`\xE9+\xFF`, "\xe9\xff", ByteMode, LiteralProven},
		{`é+界`, "é界", UTF8Mode, LiteralProven},
		{`é+界`, "éé", UTF8Mode, LiteralUnproven},
		{`é+界`, "\xa9", UTF8Mode, LiteralUnproven},
		{`(*UTF8)é+界`, "é界", ByteMode, LiteralProven},
		{`(?i:k)+end`, "end", UTF8Mode, LiteralProven},
		{`(?i:k)+end`, "k", UTF8Mode, LiteralUnproven},
		{`(?i:[sſ])+end`, "end", UTF8Mode, LiteralProven},
		{`(?i:[sſ])+end`, "s", UTF8Mode, LiteralUnproven},
		{`\Rfoo`, "foo", ByteMode, LiteralProven},
		{`\Rfoo`, "\r", ByteMode, LiteralUnproven},
		{`\h+\H+\v+\V+foo`, "foo", UTF8Mode, LiteralProven},
		{`\Cfoo`, "foo", ByteMode, LiteralProven},
		{`foo\Kbar`, "foobar", ByteMode, LiteralProven},
		{`foo\K|bar`, "foo", ByteMode, LiteralUnproven},
		{`\Aa+\z`, "a", ByteMode, LiteralProven},
		{`\ba\B`, "a", ByteMode, LiteralProven},
	} {
		t.Run(fmt.Sprintf("%s/%q/%d", tc.expr, tc.literal, tc.mode), func(t *testing.T) {
			states, start, mode, err := proofNFA(tc.expr, tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			budget := literalProofBudget{left: defaultMaxProofStates}
			got := proveRequiredLiteral(states, start, Literal(tc.literal), mode, &budget)
			if got.Status != tc.want || got.Work > defaultMaxProofStates || got.States > got.Work {
				t.Fatalf("proof=%+v want=%v remaining=%d", got, tc.want, budget.left)
			}
		})
	}
}

func TestRequiredLiteralExhaustiveReference(t *testing.T) {
	// All accepted words of these finite languages have <=4 runes. This is
	// an independent full-language oracle, not merely a few positive samples.
	for _, mode := range []InputMode{ByteMode, UTF8Mode} {
		letter := "c"
		if mode == UTF8Mode {
			letter = "é"
		}
		alphabet := []string{"a", "b", letter}
		var words []string
		var enumerate func(string, int)
		enumerate = func(prefix string, remaining int) {
			words = append(words, prefix)
			if remaining != 0 {
				for _, symbol := range alphabet {
					enumerate(prefix+symbol, remaining-1)
				}
			}
		}
		enumerate("", 4)
		for _, expr := range []string{"", "a", "a?b", "(ab|a)b", "(?:ab){1,2}",
			"[ab]{0,3}", "(a|b)" + letter, "(?i:a)b", "a{2,3}b"} {
			ref := regexp.MustCompile(`\A(?:` + expr + `)\z`)
			states, start, utf8Mode, err := proofNFA(expr, mode)
			if err != nil {
				t.Fatal(err)
			}
			var accepted []string
			for _, word := range words {
				if ref.MatchString(word) {
					accepted = append(accepted, word)
				}
			}
			// (?i:a) also accepts A, outside the small alphabet.
			if expr == "(?i:a)b" {
				accepted = append(accepted, "Ab")
			}
			for _, candidate := range words {
				if candidate == "" {
					continue
				}
				want := LiteralProven
				for _, word := range accepted {
					if !bytes.Contains([]byte(word), []byte(candidate)) {
						want = LiteralUnproven
						break
					}
				}
				budget := literalProofBudget{left: defaultMaxProofStates}
				got := proveRequiredLiteral(states, start, Literal(candidate), utf8Mode, &budget)
				if got.Status != want {
					t.Fatalf("mode=%v expr=%q candidate=%q got=%+v want=%v", mode, expr, candidate, got, want)
				}
				want = LiteralProven
				for _, word := range accepted {
					if !bytes.HasPrefix([]byte(word), []byte(candidate)) {
						want = LiteralUnproven
						break
					}
				}
				budget.left = defaultMaxProofStates
				got = proveLiteral(states, start, Literal(candidate), utf8Mode, &budget, true)
				if got.Status != want {
					t.Fatalf("prefix mode=%v expr=%q candidate=%q got=%+v want=%v", mode, expr, candidate, got, want)
				}
				want = LiteralProven
				worstEnd := 0
				for _, word := range accepted {
					at := bytes.Index([]byte(word), []byte(candidate))
					if at < 0 {
						want = LiteralUnproven
						break
					}
					if end := at + len(candidate); end > worstEnd {
						worstEnd = end
					}
				}
				budget.left = defaultMaxProofStates
				window := proveWindowLiteral(states, start, Literal(candidate), utf8Mode, &budget, 16)
				if window.Status != want || want == LiteralProven && (window.MaxEnd < worstEnd || window.MaxEnd > 16) {
					t.Fatalf("window mode=%v expr=%q candidate=%q got=%+v want=%v min=%d",
						mode, expr, candidate, window, want, worstEnd)
				}
			}
		}
	}
}

func TestProofOtherSymbolPartition(t *testing.T) {
	for _, expr := range []string{`.`, `(?s:.)`, `[ab]`, `[^\n]`, `\h`, `\H`, `\v`, `\V`,
		`\xFF`, `(?i:k)`, `(?i:[a-z])`, `(?i:K)`, `[é界]`, `[\x{D7FF}\x{E000}]`} {
		for _, mode := range []InputMode{ByteMode, UTF8Mode} {
			states, _, utf8Mode, err := proofNFA(expr, mode)
			if err != nil {
				t.Fatal(err)
			}
			for _, state := range states {
				if state.Kind != stateChar {
					continue
				}
				// Includes complete small folded classes, Unicode/byte domain
				// boundaries and special-class members, not just ASCII letters.
				for _, symbols := range []string{"", "KkK", "aAbB", "\té界", "Ssſ", "é界", "\uD7FF\uE000"} {
					alphabet := []rune(symbols)
					sort.Slice(alphabet, func(i, j int) bool { return alphabet[i] < alphabet[j] })
					budget := literalProofBudget{left: defaultMaxProofStates}
					other, complete := proofHasOther(&state, alphabet, utf8Mode, &budget)
					if !complete {
						t.Fatal("small predicate exhausted budget")
					}
					want := false
					max := rune(255)
					if utf8Mode {
						max = utf8.MaxRune
					}
					for r := rune(0); r <= max; r++ {
						if r >= 0xd800 && r <= 0xdfff {
							continue
						}
						if !matchesRune(&state, r) {
							continue
						}
						index := sort.Search(len(alphabet), func(i int) bool { return alphabet[i] >= r })
						if index == len(alphabet) || alphabet[index] != r {
							want = true
							break
						}
					}
					if want && !other {
						t.Fatalf("missing symbol: expr=%q mode=%v alphabet=%q state=%+v", expr, mode, alphabet, state)
					}
				}
			}
		}
	}
}

func TestCompileSetLiteralProofsAndBudget(t *testing.T) {
	rules := []Rule{
		{ID: 9, Expr: `(ab|a)b`, Priority: -1},
		{ID: 3, Expr: `foo.*bar`},
		{ID: 8, Expr: `a{2,4}x`},
		{ID: 1, Expr: `a?bc`},
		{ID: 4, Expr: `.*foo`},
		{ID: 5, Expr: `(*UTF8)é+界`},
	}
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	wantRequired := [][]string{{"ab"}, {"foo", "bar"}, {"aa", "x"}, {"bc"}, {"foo"}, {"é界"}}
	for i, a := range p.Explain() {
		for _, required := range wantRequired[i] {
			found := false
			for _, proof := range a.LiteralProofs {
				found = found || string(proof.Literal) == required && proof.Status == LiteralProven
			}
			if !found {
				t.Fatalf("missing proof rule=%d literal=%q analysis=%+v", a.ID, required, a)
			}
		}
		work := a.PrefixProof.Work + a.GuardCNFWork + a.GateProof.Work + a.FirstSetProof.Work + a.PlanWork
		for _, proof := range a.ClauseProofs {
			work += proof.Work
		}
		for _, proof := range a.WindowProofs {
			work += proof.Work
		}
		for _, proof := range a.LiteralProofs {
			work += proof.Work
		}
		if work > defaultMaxProofStates {
			t.Fatalf("unbounded per-rule work: %d", work)
		}
	}
	snapshot := p.Explain()
	snapshot[0].LiteralProofs[0].Literal[0] ^= 1
	snapshot[0].LiteralProofs[0].Status = LiteralUnproven
	if reflect.DeepEqual(snapshot[0].LiteralProofs, p.Explain()[0].LiteralProofs) {
		t.Fatal("Explain exposed mutable proof storage")
	}
	limited, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping, Limits: Limits{MaxProofStates: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range limited.Explain() {
		for _, proof := range a.LiteralProofs {
			if proof.Status != LiteralProofLimit {
				t.Fatalf("tiny proof budget did not degrade: %+v", proof)
			}
		}
	}
	data := []byte("abb fooXbar aaax bc éé界")
	want, _ := scanPlanChunks(t, p, data, 0)
	for _, width := range []int{0, 1, 2, 7} {
		got, _ := scanPlanChunks(t, limited, data, width)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("proof exhaustion changed matches: width=%d got=%v want=%v", width, got, want)
		}
	}
	fast, err := CompileSet([]Rule{{Expr: "literal"}}, Options{})
	if err != nil || fast.Explain()[0].LiteralProofs[0].Status != LiteralProven {
		t.Fatalf("singleton-language proof: program=%v err=%v", fast, err)
	}
	if _, err := CompileSet([]Rule{{Expr: "a"}}, Options{Limits: Limits{MaxProofStates: -1}}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("negative proof budget error=%v", err)
	}
}

func TestRequiredLiteralWorkLimit(t *testing.T) {
	states, start, mode, err := proofNFA(`(?:a|aa|aaa|aaaa)*a{8}b`, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, 1, 2, 8, 16, 64, 256} {
		budget := literalProofBudget{left: limit}
		proof := proveRequiredLiteral(states, start, Literal("aaaaaaaab"), mode, &budget)
		if proof.Work > limit || proof.States > proof.Work || budget.left < 0 {
			t.Fatalf("budget exceeded limit=%d proof=%+v remaining=%d", limit, proof, budget.left)
		}
		if limit < 16 && proof.Status != LiteralProofLimit {
			t.Fatalf("small budget did not stop proof: %+v", proof)
		}
	}
}

func TestProofChargesLargePredicates(t *testing.T) {
	// Clipped-out ranges are still work. Neither an alphabet membership
	// check nor the other-symbol test may walk them for free.
	var ranges []rune
	for r := rune(0x1000); r < 0x2000; r += 2 {
		ranges = append(ranges, r, r)
	}
	states := []nfaState{
		{Kind: stateChar, Ranges: ranges, Out1: 1, Out2: -1},
		{Kind: stateMatch, Out1: -1, Out2: -1},
	}
	budget := literalProofBudget{left: 32}
	proof := proveRequiredLiteral(states, 0, Literal("a"), false, &budget)
	if proof.Status != LiteralProofLimit || proof.Work > 32 {
		t.Fatalf("large predicate bypassed proof budget: %+v", proof)
	}
	budget.left = 32
	if _, complete := proofHasOther(&states[0], []rune{'a'}, false, &budget); complete || budget.left != 0 {
		t.Fatalf("out-of-domain ranges were uncharged: complete=%t remaining=%d", complete, budget.left)
	}
}

func TestRepresentativeWordBounds(t *testing.T) {
	for _, tc := range []struct {
		expr string
		mode InputMode
		max  int
		want string
		ok   bool
	}{
		{`(ab|a)b`, ByteMode, 8, "ab", true},
		{`a{3}`, ByteMode, 2, "", false},
		{`a{3}`, ByteMode, 3, "aaa", true},
		{`a{0,3}b`, ByteMode, 2, "b", true},
		{`a+b`, ByteMode, 2, "ab", true},
		{`[ab]`, ByteMode, 1, "a", true},
		{`.`, ByteMode, 1, "\x00", true},
		{`.`, ByteMode, 0, "", false},
		{`(?s:.)`, UTF8Mode, 1, "\x00", true},
		{`é`, UTF8Mode, 1, "", false},
		{`é`, UTF8Mode, 2, "é", true},
		{`界`, ByteMode, 8, "", false},
		{`\h\H\v\V\C\K\Z`, ByteMode, 8, "\t\x00\n\x00\x00", true},
		{`\A(a*)\z`, ByteMode, 0, "", true},
	} {
		flags := FlagAllowEmpty
		if tc.mode == UTF8Mode {
			flags |= FlagUTF8
		}
		rx, flags, special, err := preparePattern(tc.expr, flags)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := representativeWord(rx, flags&FlagUTF8 != 0, special, tc.max)
		if ok != tc.ok || ok && (string(got) != tc.want || len(got) > tc.max) {
			t.Fatalf("expr=%q max=%d got=%q,%t want=%q,%t", tc.expr, tc.max, got, ok, tc.want, tc.ok)
		}
	}
}

func BenchmarkRequiredLiteralProof(b *testing.B) {
	for _, expr := range []string{`(ab|a)b`, `foo.*bar`, `(?:a|aa|aaa|aaaa)*a{8}b`} {
		states, start, mode, err := proofNFA(expr, ByteMode)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(expr, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				budget := literalProofBudget{left: defaultMaxProofStates}
				proveRequiredLiteral(states, start, Literal("ab"), mode, &budget)
			}
		})
	}
}

func FuzzRequiredLiteralProof(f *testing.F) {
	for _, seed := range []struct{ expr, candidate, data string }{
		{`(ab|a)b`, "ab", "abb"},
		{`a{2,4}b`, "aa", "aaab"},
		{`(?i:k)+end`, "k", "Kend"},
		{`é+界`, "é界", "éé界"},
		{`(?:a?)*`, "a", ""},
		{`[^\n]*aba`, "aba", "baba"},
	} {
		f.Add(seed.expr, []byte(seed.candidate), []byte(seed.data))
	}
	f.Fuzz(func(t *testing.T, expr string, candidate, data []byte) {
		if len(expr) > 128 || len(candidate) > 24 || len(data) > 128 ||
			!utf8.Valid(data) || !utf8.ValidString(expr) {
			return
		}
		ref, err := regexp.Compile(`\A(?:` + expr + `)\z`)
		if err != nil {
			return
		}
		states, start, mode, err := proofNFA(expr, UTF8Mode)
		if err != nil || len(states) > 1024 {
			return
		}
		budget := literalProofBudget{left: 4096}
		proof := proveRequiredLiteral(states, start, candidate, mode, &budget)
		if proof.Work > 4096 || proof.States > proof.Work {
			t.Fatalf("unbounded proof: %+v", proof)
		}
		if proof.Status == LiteralProven && ref.Match(data) && !bytes.Contains(data, candidate) {
			t.Fatalf("unsound proof expr=%q candidate=%q witness=%q proof=%+v", expr, candidate, data, proof)
		}
		budget.left = 4096
		proof = proveLiteral(states, start, candidate, mode, &budget, true)
		if proof.Work > 4096 || proof.States > proof.Work {
			t.Fatalf("unbounded prefix proof: %+v", proof)
		}
		if proof.Status == LiteralProven && ref.Match(data) && !bytes.HasPrefix(data, candidate) {
			t.Fatalf("unsound prefix proof expr=%q candidate=%q witness=%q proof=%+v", expr, candidate, data, proof)
		}
		budget.left = 4096
		window := proveWindowLiteral(states, start, candidate, mode, &budget, 64)
		if window.Work > 4096 || window.States > window.Work {
			t.Fatalf("unbounded window proof: %+v", window)
		}
		if window.Status == LiteralProven && ref.Match(data) {
			at := bytes.Index(data, candidate)
			if at < 0 || at+len(candidate) > window.MaxEnd || window.MaxEnd > 64 {
				t.Fatalf("unsound window expr=%q candidate=%q witness=%q proof=%+v", expr, candidate, data, window)
			}
		}
	})
}
