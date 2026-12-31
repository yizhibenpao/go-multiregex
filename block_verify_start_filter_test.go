package acregexp

import (
	"strings"
	"testing"
)

func TestVerifyBlockNFAStartFilters(t *testing.T) {
	db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `a\b`})
	var work blockVerifier
	if got := verifyBlock(db, &work, "x", db.byteStarts); got {
		t.Fatal("non-matching input was accepted")
	}
	if len(work.dfaStarts) != 0 {
		t.Fatalf("NFA-only fixture produced DFA starts: %v", work.dfaStarts)
	}
	if len(work.nfaStarts) == 0 || len(work.nfaStarts) != len(work.nfaFilters) {
		t.Fatalf("NFA starts and filters are not aligned: starts=%v filters=%v",
			work.nfaStarts, work.nfaFilters)
	}
	if len(work.rt.nfaStartFilters) != len(work.nfaStarts) {
		t.Fatalf("runtime filters=%d, NFA starts=%d",
			len(work.rt.nfaStartFilters), len(work.nfaStarts))
	}
	foundEnabled := false
	for _, filter := range work.nfaFilters {
		if filter.enabled {
			foundEnabled = true
			break
		}
	}
	if !foundEnabled {
		t.Fatalf("fixture did not produce an enabled NFA start filter: %+v", work.nfaFilters)
	}
	if !work.rt.idleStartFilterRejects('x', true, false, false) {
		t.Fatal("enabled NFA start filter did not reject an impossible first byte")
	}
}

func TestVerifyBlockNFAStartFilterDifferential(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a\b`},
		Expression{ID: 2, Pattern: `ab+c`},
	)
	var filtered, unfiltered blockVerifier
	unfiltered.disableStartFilters = true
	for _, input := range []string{
		"", "a", "a ", "ab", "abx", "abc", "xxa ", "xxabxc", "z", "\x00a ",
	} {
		want := scanBlockVisible(t, db, []byte(input))
		if got := verifyBlock(db, &filtered, input, db.byteStarts); got != want {
			t.Errorf("filtered verifyBlock(%q)=%t, Scan=%t", input, got, want)
		}
		if got := verifyBlock(db, &unfiltered, input, db.byteStarts); got != want {
			t.Errorf("unfiltered verifyBlock(%q)=%t, Scan=%t", input, got, want)
		}
	}
}

func TestVerifyBlockCanDisableNFAStartFilters(t *testing.T) {
	db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `a\b`})
	var work blockVerifier
	work.disableStartFilters = true
	if got := verifyBlock(db, &work, "x", db.byteStarts); got {
		t.Fatal("disabled-filter verifier accepted a non-matching input")
	}
	if len(work.rt.nfaStartFilters) != 0 {
		t.Fatalf("disabled-filter verifier installed filters: %v", work.rt.nfaStartFilters)
	}
}

func TestVerifyBlockDFAFallbackRetainsStartFilters(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `ab+c`},
		Expression{ID: 2, Pattern: `z\b`},
	)
	work := blockVerifier{config: lazyDFAConfig{maxStates: 1, maxBytes: 1 << 20}}
	if got := verifyBlock(db, &work, "xxabx", db.byteStarts); got {
		t.Fatal("fallback fixture unexpectedly matched")
	}
	if work.fallbacks == 0 || !work.dfa.frozen {
		t.Fatalf("DFA fallback was not exercised: fallbacks=%d frozen=%t misses=%d",
			work.fallbacks, work.dfa.frozen, work.misses)
	}
	if len(work.rt.nfaStarts) != len(work.allStarts) ||
		len(work.rt.nfaStartFilters) != len(work.allFilters) {
		t.Fatalf("fallback start/filter alignment lost: starts=%d/%d filters=%d/%d",
			len(work.rt.nfaStarts), len(work.allStarts),
			len(work.rt.nfaStartFilters), len(work.allFilters))
	}
}

func TestVerifyBlockTrackAllStartsAndEmptyFilters(t *testing.T) {
	t.Run("track-all-starts", func(t *testing.T) {
		db := compileBlockVerifyTest(t,
			Expression{
				ID:         1,
				Pattern:    `a+`,
				Extensions: &ExpressionExtensions{HasMinLength: true, MinLength: 1},
			},
		)
		if !db.trackAllStarts {
			t.Fatal("fixture did not enable trackAllStarts")
		}
		var work blockVerifier
		if got := verifyBlock(db, &work, "x", db.byteStarts); got {
			t.Fatal("trackAllStarts fixture accepted a non-matching input")
		}
		if len(work.rt.nfaStartFilters) != 0 {
			t.Fatalf("trackAllStarts installed start filters: %v", work.rt.nfaStartFilters)
		}
	})

	t.Run("empty-filter", func(t *testing.T) {
		db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `.*a\b`})
		var work blockVerifier
		if got := verifyBlock(db, &work, "x", db.byteStarts); got {
			t.Fatal("empty-filter fixture accepted a non-matching input")
		}
		if len(work.nfaStarts) != len(work.nfaFilters) ||
			len(work.rt.nfaStartFilters) != len(work.nfaStarts) {
			t.Fatalf("empty-filter alignment lost: starts=%d/%d runtime filters=%d",
				len(work.nfaStarts), len(work.nfaFilters), len(work.rt.nfaStartFilters))
		}
		for _, filter := range work.nfaFilters {
			if filter.enabled {
				t.Fatalf("expected an empty start filter, got %+v", filter)
			}
		}
	})
}

func TestVerifyBlockTrackAllStartsDFAFallback(t *testing.T) {
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `ab+c`},
		Expression{
			ID:         2,
			Pattern:    `a.*e\b`,
			Extensions: &ExpressionExtensions{HasMinLength: true, MinLength: 1},
		},
	)
	if !db.trackAllStarts {
		t.Fatal("fixture did not enable trackAllStarts")
	}
	for _, test := range []struct {
		name   string
		config lazyDFAConfig
		input  string
		want   bool
		midRun bool
	}{
		{
			name:   "initial-frozen-dfa-path",
			config: lazyDFAConfig{maxStates: 2, maxBytes: 100},
			input:  "abbc",
			want:   true,
		},
		{
			name:   "initial-frozen-nfa-path",
			config: lazyDFAConfig{maxStates: 2, maxBytes: 100},
			input:  "abbe",
			want:   true,
		},
		{
			name:   "mid-run-exhaustion-dfa-path",
			config: lazyDFAConfig{maxStates: 2, maxBytes: 1 << 20},
			input:  "abbc",
			want:   true,
			midRun: true,
		},
		{
			name:   "mid-run-exhaustion-nfa-path",
			config: lazyDFAConfig{maxStates: 2, maxBytes: 1 << 20},
			input:  "abbe",
			want:   true,
			midRun: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := scanBlockVisible(t, db, []byte(test.input))
			if want != test.want {
				t.Fatalf("full Scan(%q)=%t, want %t", test.input, want, test.want)
			}
			for _, stringInput := range []bool{false, true} {
				work := blockVerifier{config: test.config}
				var got bool
				if stringInput {
					got = verifyBlock(db, &work, test.input, db.byteStarts)
				} else {
					got = verifyBlock(db, &work, []byte(test.input), db.byteStarts)
				}
				if got != want {
					t.Errorf("verifyBlock stringInput=%t (%q)=%t, full Scan=%t",
						stringInput, test.input, got, want)
				}
				if work.fallbacks == 0 || !work.dfa.frozen {
					t.Errorf("DFA fallback was not exercised: fallbacks=%d frozen=%t misses=%d",
						work.fallbacks, work.dfa.frozen, work.misses)
				}
				if test.midRun && work.misses == 0 {
					t.Errorf("mid-run budget exhaustion did not attempt a DFA transition")
				}
				if test.midRun && len(work.dfa.states[work.dfa.current].subset) == 0 {
					t.Errorf("mid-run exhaustion did not retain a live DFA subset")
				}
				if len(work.rt.nfaStartFilters) != 0 {
					t.Errorf("trackAllStarts installed filters after fallback: %v",
						work.rt.nfaStartFilters)
				}
				if len(work.rt.nfaStarts) != len(work.allStarts) {
					t.Errorf("fallback did not switch to all starts: runtime=%d all=%d",
						len(work.rt.nfaStarts), len(work.allStarts))
				}
			}
		})
	}
}

func BenchmarkVerifyBlockNFAStartFilter(b *testing.B) {
	expressions := make([]Expression, 26)
	for i := range expressions {
		value := byte('a' + i)
		expressions[i] = Expression{
			ID:      uint32(i + 1),
			Pattern: string(value) + `\b`,
		}
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		b.Fatal(err)
	}
	data := []byte(strings.Repeat("!", 32))
	b.Run("filtered", func(b *testing.B) {
		var work blockVerifier
		if verifyBlock(db, &work, data, db.byteStarts) {
			b.Fatal("warmup unexpectedly matched")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if verifyBlock(db, &work, data, db.byteStarts) {
				b.Fatal("unexpected match")
			}
		}
	})
	b.Run("disabled", func(b *testing.B) {
		work := blockVerifier{disableStartFilters: true}
		if verifyBlock(db, &work, data, db.byteStarts) {
			b.Fatal("warmup unexpectedly matched")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if verifyBlock(db, &work, data, db.byteStarts) {
				b.Fatal("unexpected match")
			}
		}
	})
}
