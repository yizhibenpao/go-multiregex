package acregexp

import (
	"os"
	"testing"
)

func compileBlockVerifyTest(t *testing.T, expressions ...Expression) *Database {
	t.Helper()
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func scanBlockVisible(t *testing.T, db *Database, data []byte) bool {
	t.Helper()
	found := false
	if err := db.Scan(data, func(Match) error {
		found = true
		return nil
	}); err != nil {
		t.Fatalf("Scan(%q): %v", data, err)
	}
	return found
}

func TestVerifyBlockDifferential(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a+`},
		Expression{ID: 2, Pattern: `(?:foo)?bar`},
		Expression{ID: 3, Pattern: `foo.*bar`},
		Expression{ID: 4, Pattern: `^x+$`},
		Expression{ID: 5, Pattern: `a\b`},
		Expression{ID: 6, Pattern: `a\Kb`},
		Expression{ID: 7, Pattern: `quiet+`, Flags: FlagQuiet},
	)
	var w blockVerifier
	inputs := [][]byte{
		nil, []byte("bar"), []byte("foobar"), []byte("barfoo"),
		[]byte("x"), []byte("xx"), []byte("a "), []byte("ab"),
		[]byte("quiet"), []byte("quietx"), {0, 'a'},
	}
	for _, input := range inputs {
		want := scanBlockVisible(t, db, input)
		if got := verifyBlock(db, &w, input, db.byteStarts); got != want {
			t.Fatalf("verifyBlock(%q)=%t, Scan visible result=%t", input, got, want)
		}
		if got := verifyBlock(db, &w, string(input), db.byteStarts); got != want {
			t.Fatalf("verifyBlock string(%q)=%t, Scan visible result=%t", input, got, want)
		}
	}
	if w.hits == 0 || w.misses == 0 {
		t.Fatalf("DFA cache was not reused: hits=%d misses=%d", w.hits, w.misses)
	}
	if w.fallbacks == 0 {
		t.Fatal("assertion/Quiet starts did not use exact NFA fallback")
	}
}

func TestVerifyBlockQuietVisibility(t *testing.T) {
	quiet := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a+`, Flags: FlagQuiet},
	)
	var quietWork blockVerifier
	for _, input := range []string{"", "aaa", "b"} {
		want := scanBlockVisible(t, quiet, []byte(input))
		if got := verifyBlock(quiet, &quietWork, input, quiet.byteStarts); got != want {
			t.Fatalf("Quiet-only verifyBlock(%q)=%t, Scan visible result=%t", input, got, want)
		}
	}
	if len(quietWork.dfaStarts) != 0 {
		t.Fatalf("Quiet accept entered DFA: starts=%v", quietWork.dfaStarts)
	}

	quietWork.prepare(quiet)
	config := lazyDFAConfig{maxStates: defaultMaxDFAStates, maxBytes: defaultMaxDFABytes}
	quietWork.dfa.prepare(quiet, quiet.byteStarts, config)
	if matched, exhausted := quietWork.dfa.step(quiet, 'a', &quietWork); matched || exhausted {
		t.Fatalf("Quiet transition was visible to the boolean DFA: matched=%t exhausted=%t",
			matched, exhausted)
	}
	if quietWork.dfa.acceptsAtEOF(quiet) {
		t.Fatal("Quiet EOF acceptance was visible to the boolean DFA")
	}

	mixed := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a+`, Flags: FlagQuiet},
		Expression{ID: 2, Pattern: `b+`},
	)
	var mixedWork blockVerifier
	for _, input := range []string{"aaa", "aaab", "bbb"} {
		want := scanBlockVisible(t, mixed, []byte(input))
		if got := verifyBlock(mixed, &mixedWork, input, mixed.byteStarts); got != want {
			t.Fatalf("mixed verifyBlock(%q)=%t, Scan visible result=%t", input, got, want)
		}
	}
	if len(mixedWork.dfaStarts) != 1 || len(mixedWork.nfaStarts) != 1 {
		t.Fatalf("Quiet and visible starts were not separated: DFA=%v NFA=%v",
			mixedWork.dfaStarts, mixedWork.nfaStarts)
	}
}

func TestVerifyBlockAnyModeResetAndVisibility(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `^a+`},
		Expression{ID: 2, Pattern: `^q+`, Flags: FlagQuiet},
		Expression{ID: 3, Pattern: `^b+`, Flags: FlagSingleMatch},
		Expression{
			ID:         4,
			Pattern:    `c+`,
			Extensions: &ExpressionExtensions{HasMinLength: true, MinLength: 2},
		},
	)
	var work blockVerifier
	for _, test := range []struct {
		input string
		want  bool
	}{
		{"aa", true},
		{"z", false},
		{"qq", false},
		{"bbb", true},
		{"c", false},
		{"cc", true},
		{"z", false},
	} {
		want := scanBlockVisible(t, db, []byte(test.input))
		if want != test.want {
			t.Fatalf("test fixture Scan(%q)=%t, want %t", test.input, want, test.want)
		}
		if got := verifyBlock(db, &work, test.input, db.byteStarts); got != want {
			t.Fatalf("verifyBlock(%q)=%t, Scan=%t", test.input, got, want)
		}
	}

	if blockNFAAccepted(&runtimeState{anyMatched: true}, ErrResourceLimit) {
		t.Fatal("any-mode state converted a resource error into an accepted match")
	}
}

func TestVerifyBlockCandidateSubsetAndACIsolation(t *testing.T) {
	db, gate := compileBlockGateTest(t,
		`foo.*bar`, `(?:foo)?bar`, `foo|bar`, `.*foo.*bar`,
		`a(b|c)d`, `(?:foo|far)x`, `xfoo|ybar`, `x?bar`)
	candidates := blockCandidates(gate, &blockGateScratch{}, []byte("bar"))
	if !containsInt(candidates, db.byteStarts[1]) {
		t.Fatalf("required-literal gate omitted the optional-prefix rule: %v", candidates)
	}
	if got, want := verifyBlock(db, &blockVerifier{}, []byte("bar"), candidates),
		scanBlockVisible(t, db, []byte("bar")); got != want {
		t.Fatalf("filtered candidates returned %t, full Scan returned %t", got, want)
	}

	withLiteral := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `plainliteral`, Flags: FlagLiteral},
		Expression{ID: 2, Pattern: `x+`},
	)
	if !scanBlockVisible(t, withLiteral, []byte("plainliteral")) {
		t.Fatal("literal control did not match")
	}
	if verifyBlock(withLiteral, &blockVerifier{}, []byte("plainliteral"), withLiteral.byteStarts) {
		t.Fatal("verifier scanned the caller-owned AC instead of only supplied NFA starts")
	}
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestVerifyBlockDFAExhaustionContinuesWithoutReplay(t *testing.T) {
	db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `ab+c`})
	inputs := []struct {
		data   string
		config lazyDFAConfig
	}{
		{"xxabbbc", lazyDFAConfig{maxStates: 2, maxBytes: 1 << 20}},
		{"xxabbb", lazyDFAConfig{maxStates: 4096, maxBytes: 1700}},
	}
	for _, test := range inputs {
		w := blockVerifier{config: test.config}
		for _, data := range []string{test.data, "xxabbb", test.data} {
			want := scanBlockVisible(t, db, []byte(data))
			if got := verifyBlock(db, &w, data, db.byteStarts); got != want {
				t.Fatalf("config=%+v verifyBlock(%q)=%t, Scan=%t",
					test.config, data, got, want)
			}
		}
		if w.fallbacks == 0 || w.misses == 0 {
			t.Fatalf("cache budget did not exercise fallback: config=%+v hits=%d misses=%d fallbacks=%d",
				test.config, w.hits, w.misses, w.fallbacks)
		}
		if len(w.dfa.states) > test.config.maxStates || w.dfa.bytes > test.config.maxBytes {
			t.Fatalf("DFA cache exceeded budget: states=%d/%d bytes=%d/%d",
				len(w.dfa.states), test.config.maxStates, w.dfa.bytes, test.config.maxBytes)
		}
	}
}

func TestVerifyBlockDFACandidateSetIsolationAndWarmCache(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a+`},
		Expression{ID: 2, Pattern: `b+`},
	)
	var w blockVerifier
	a, b := db.byteStarts[0], db.byteStarts[1]
	if !verifyBlock(db, &w, "aa", []int{a}) {
		t.Fatal("a+ candidate did not match")
	}
	if verifyBlock(db, &w, "aa", []int{b}) {
		t.Fatal("DFA cache was reused for a different candidate set")
	}
	if !verifyBlock(db, &w, "bb", []int{b}) || !verifyBlock(db, &w, "bb", []int{b}) {
		t.Fatal("b+ candidate did not match")
	}
	if w.hits == 0 {
		t.Fatalf("repeated candidate set did not hit the cache: %+v", w)
	}
}

func TestVerifyBlockRealPerexMixedRules(t *testing.T) {
	serialized, err := os.ReadFile("../Client_alpha_0.1/build/RexDB/linux/amd64/perex.db")
	if err != nil {
		t.Skipf("perex.db fixture is unavailable: %v", err)
	}
	db, err := Deserialize(serialized)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.byteStarts) == 0 {
		t.Fatal("perex.db has no byte-mode NFA starts")
	}

	var w blockVerifier
	input := []byte("OpenSSL 1.1.1w")
	want := scanBlockVisible(t, db, input)
	if got := verifyBlock(db, &w, input, db.byteStarts); got != want {
		t.Fatalf("perex verifyBlock=%t, Scan=%t", got, want)
	}
	if got := verifyBlock(db, &w, string(input), db.byteStarts); got != want {
		t.Fatalf("perex AnyString verifyBlock=%t, Scan=%t", got, want)
	}
	if len(w.dfaStarts) == 0 || len(w.nfaStarts) == 0 {
		t.Fatalf("perex rules did not exercise mixed DFA/NFA groups: DFA=%d NFA=%d",
			len(w.dfaStarts), len(w.nfaStarts))
	}
	if w.hits == 0 || w.misses == 0 || w.fallbacks == 0 {
		t.Fatalf("perex verifier counters do not show mixed execution: hits=%d misses=%d fallbacks=%d",
			w.hits, w.misses, w.fallbacks)
	}

	// A repeated warm call should preserve the same exact answer and exercise
	// cached transitions without growing or replacing the candidate-set cache.
	before := append([]blockBooleanState(nil), w.dfa.states...)
	if got := verifyBlock(db, &w, input, db.byteStarts); got != want {
		t.Fatalf("warm perex verifyBlock=%t, Scan=%t", got, want)
	}
	if len(before) != len(w.dfa.states) {
		t.Fatalf("warm perex call changed cached DFA state count: %d -> %d",
			len(before), len(w.dfa.states))
	}
}

func TestVerifyBlockEmptyInputAndEOFAssertions(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `\A\z`, Flags: FlagAllowEmpty},
		Expression{ID: 2, Pattern: `^a+$`},
	)
	var w blockVerifier
	for _, input := range []string{"", "a", "aa", "ab"} {
		want := scanBlockVisible(t, db, []byte(input))
		if got := verifyBlock(db, &w, input, db.byteStarts); got != want {
			t.Fatalf("verifyBlock(%q)=%t, Scan=%t", input, got, want)
		}
	}
}

func TestVerifyBlockWarmStringHasNoAllocations(t *testing.T) {
	db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `ab+c`})
	var w blockVerifier
	if !verifyBlock(db, &w, "abbbc", db.byteStarts) {
		t.Fatal("warmup did not match")
	}
	allocs := testing.AllocsPerRun(20, func() {
		if !verifyBlock(db, &w, "abbbc", db.byteStarts) {
			t.Fatal("warm scan did not match")
		}
	})
	if allocs != 0 {
		t.Fatalf("warm string verification allocated: %v", allocs)
	}
}

func TestVerifyBlockStartSubsetIsExact(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a+`},
		Expression{ID: 2, Pattern: `b+`},
	)
	if verifyBlock(db, &blockVerifier{}, "aaa", db.byteStarts[1:]) {
		t.Fatal("excluded start was evaluated")
	}
	if !verifyBlock(db, &blockVerifier{}, "bbb", db.byteStarts[1:]) {
		t.Fatal("included start was not evaluated")
	}
}
