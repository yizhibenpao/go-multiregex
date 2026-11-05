package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestOrderedReplayWorkBound(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, size := range []int{128, 512} {
			t.Run(fmt.Sprintf("dfa=%t/n=%d", enabled, size), func(t *testing.T) {
				p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{
					MatchMode: FindAllNonOverlapping, EnableDFA: enabled,
				})
				if err != nil {
					t.Fatal(err)
				}
				input := bytes.Repeat([]byte("a"), size)
				for _, width := range []int{0, 1, 17} {
					matches, s := scanPlanChunks(t, p, input, width)
					if len(matches) != size {
						t.Fatalf("lost matches: %d != %d", len(matches), size)
					}
					for index, match := range matches {
						if match != (Match{RuleID: 1, Start: int64(index), End: int64(index + 1)}) {
							t.Fatalf("incorrect result: %v", match)
						}
					}
					stats := s.Stats()
					if width == 0 {
						t.Logf("steps=%d proofHits=%d proofBytes=%d", stats.ScanSteps, stats.ReplayHits, stats.ReplayBytes)
					}
					if stats.ScanSteps > uint64(8*size+32) || stats.ReplayHits == 0 {
						t.Fatalf("quadratic/unpruned replay: width=%d stats=%+v", width, stats)
					}
				}
			})
		}
	}
}

func FuzzOrderedReplayDifferential(f *testing.F) {
	f.Add(uint8(0), bytes.Repeat([]byte{0}, 128), uint8(1), uint8(32))
	f.Add(uint8(1), []byte{0, 0, 0, 6, 0, 0, 7, 0, 6, 0}, uint8(3), uint8(2))
	f.Add(uint8(6), bytes.Repeat([]byte{0, 1}, 64), uint8(2), uint8(4))
	f.Fuzz(func(t *testing.T, pattern uint8, input []byte, width, states uint8) {
		if len(input) > 512 {
			return
		}
		catalog := []string{
			`a.*z|a`, `a[^X]*z|a`, `a.*z|a.*y|a`, `(?:a?)*z|a`,
			`[ab]*z|a?`, `(?:a.*z|)`, `[é界].*z|[é界]`,
			`(?m:a.*z$)|a`, `a.*z\b|a`, `a*?z|a`,
		}
		expr := catalog[int(pattern)%len(catalog)]
		mode := ByteMode
		alphabet := []rune("aaaaabXz\n ")
		if int(pattern)%len(catalog) == 6 {
			mode = UTF8Mode
			alphabet = []rune("é界é界Xz\n ")
		}
		var text []rune
		for _, value := range input {
			text = append(text, alphabet[int(value)%len(alphabet)])
		}
		data := []byte(string(text))
		rules := []Rule{{ID: 1, Expr: expr}}
		want, err := orderedGoOracle(rules, data, FindAllNonOverlapping)
		if err != nil {
			t.Fatal(err)
		}
		for _, enabled := range []bool{false, true} {
			p, err := CompileSet(rules, Options{
				InputMode: mode, MatchMode: FindAllNonOverlapping, EnableDFA: enabled,
				Limits: Limits{MaxDFAStates: 1 + int(states%32)},
			})
			if err != nil {
				t.Fatal(err)
			}
			got, _ := scanPlanChunks(t, p, data, 1+int(width%17))
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("expr=%q text=%q dfa=%t got=%v want=%v", expr, text, enabled, got, want)
			}
		}
	})
}

func TestOrderedReplayGoDifferential(t *testing.T) {
	cases := []struct {
		rules []Rule
		data  []byte
		mode  InputMode
	}{
		{[]Rule{{ID: 1, Expr: `a(?:a|b)*z|a`}}, bytes.Repeat([]byte("a"), 512), ByteMode},
		{[]Rule{{ID: 1, Expr: `[ab]+z|[ab]`}}, bytes.Repeat([]byte("ab"), 256), ByteMode},
		{[]Rule{{ID: 1, Expr: `a.*z|a.*y|a`}}, bytes.Repeat([]byte("a"), 512), ByteMode},
		{[]Rule{{ID: 1, Expr: `(?:a?)*z|a`}}, bytes.Repeat([]byte("a"), 512), ByteMode},
		{[]Rule{{ID: 1, Expr: `(?:a.*z|)`}}, bytes.Repeat([]byte("a"), 512), ByteMode},
		{[]Rule{{ID: 1, Expr: `[ab]*z|a?`}}, bytes.Repeat([]byte("ab"), 256), ByteMode},
		{[]Rule{{ID: 1, Expr: `a.*z`, Priority: -1}, {ID: 2, Expr: `a`}}, bytes.Repeat([]byte("a"), 512), ByteMode},
		{[]Rule{{ID: 1, Expr: `a.*z|a`}}, []byte("aaaa\naaz\naaa\naaz"), ByteMode},
		{[]Rule{{ID: 1, Expr: `a[^X]*z|a`}}, []byte("aaaaXaaazXaaaXaz"), ByteMode},
		{[]Rule{{ID: 1, Expr: `(?m:a.*z$)|a`}}, []byte("aaaa\naaz\naaaa\n"), ByteMode},
		{[]Rule{{ID: 1, Expr: `a.*z\b|a`}}, []byte("aaaa\naaz \naaaz"), ByteMode},
		{[]Rule{{ID: 1, Expr: `[é界].*z|[é界]`}}, bytes.Repeat([]byte("é界"), 256), UTF8Mode},
		{[]Rule{{ID: 1, Expr: `é.*z|é`}}, []byte("ééé\nééz\néé"), UTF8Mode},
	}
	for index, tc := range cases {
		want, err := orderedGoOracle(tc.rules, tc.data, FindAllNonOverlapping)
		if err != nil {
			t.Fatal(err)
		}
		for _, enabled := range []bool{false, true} {
			p, err := CompileSet(tc.rules, Options{
				InputMode: tc.mode, MatchMode: FindAllNonOverlapping, EnableDFA: enabled,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, width := range []int{0, 1, 3, 63, 64, 65} {
				got, scanner := scanPlanChunks(t, p, tc.data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case=%d dfa=%t width=%d got=%v want=%v", index, enabled, width, got, want)
				}
				if stats := scanner.Stats(); stats.ScanSteps > uint64(12*len(tc.data)+64) {
					t.Fatalf("case=%d dfa=%t repeated failed suffix: %+v", index, enabled, stats)
				}
			}
			var direct []Match
			if err := p.NewScanner().ScanBytes(tc.data, true, func(m Match) bool {
				direct = append(direct, m)
				return true
			}); err != nil || !reflect.DeepEqual(direct, want) {
				t.Fatalf("case=%d direct-final dfa=%t got=%v want=%v err=%v", index, enabled, direct, want, err)
			}
		}
	}
}

func TestReplayMemoEvidenceAndRecycling(t *testing.T) {
	memo := newReplayMemo(4096)
	raw := []orderedThread{{state: 1}, {state: 2}}
	for _, pos := range []uint64{1, 63, 64, 127} {
		if err := memo.record(pos, raw); err != nil {
			t.Fatal(err)
		}
		if page := memo.at(pos); page != nil {
			t.Fatal("unconfirmed evidence used for pruning")
		}
	}
	memo.discardPending()
	if err := memo.confirm(); err != nil || memo.at(1) != nil {
		t.Fatal("discarded evidence became a proof")
	}
	for _, pos := range []uint64{1, 63, 64, 127} {
		if err := memo.record(pos, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := memo.confirm(); err != nil {
		t.Fatal(err)
	}
	for _, pos := range []uint64{1, 63, 64, 127} {
		if page := memo.at(pos); !page.contains(1, pos) || !page.contains(2, pos) || page.contains(3, pos) {
			t.Fatalf("proof lost/overgeneralized at %d", pos)
		}
	}
	// Merging a new path into the same page must keep both sets of evidence.
	if err := memo.record(65, []orderedThread{{state: 3}}); err != nil {
		t.Fatal(err)
	}
	if err := memo.confirm(); err != nil || !memo.at(65).contains(3, 65) || !memo.at(64).contains(1, 64) {
		t.Fatal("page merge lost evidence")
	}
	memo.advance(128)
	if memo.at(1) != nil || memo.at(64) != nil || len(memo.dead) != 0 {
		t.Fatal("committed prefix still holds proofs")
	}
	warm := memo.bytes
	for block := uint64(2); block < 1000; block++ {
		pos := block << 6
		if err := memo.record(pos, []orderedThread{{state: 1}, {state: 2}}); err != nil {
			t.Fatal(err)
		}
		if err := memo.confirm(); err != nil {
			t.Fatal(err)
		}
		memo.advance(pos + 64)
	}
	if memo.bytes != warm {
		t.Fatalf("pooled storage kept growing: %d -> %d", warm, memo.bytes)
	}
}

func TestUnconditionalAcceptReachability(t *testing.T) {
	states := []nfaState{
		{Kind: stateEpsilon, Out1: 1, Out2: -1},
		{Kind: stateEpsilon, Out1: 0, Out2: 2},
		{Kind: stateMatch, Out1: -1, Out2: -1},
		{Kind: stateChar, Out1: 2, Out2: -1},
		{Kind: stateAssert, Out1: 2, Out2: -1},
		{Kind: stateEpsilon, Out1: 3, Out2: 4},
		{Kind: stateEpsilon, Out1: 7, Out2: -1},
		{Kind: stateEpsilon, Out1: 6, Out2: -1},
	}
	want := []bool{true, true, true, false, false, false, false, false}
	if got := unconditionalAccept(states); !reflect.DeepEqual(got, want) {
		t.Fatalf("unconditional epsilon acceptance = %v, want %v", got, want)
	}
}

func TestReplayMemoMergeBudget(t *testing.T) {
	memo := newReplayMemo(2*512 + 2*64)
	if err := memo.record(1, []orderedThread{{state: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := memo.confirm(); err != nil {
		t.Fatal(err)
	}
	if err := memo.record(1, []orderedThread{{state: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := memo.confirm(); !errors.Is(err, ErrResourceLimit) || memo.bytes > memo.limit {
		t.Fatalf("merging exceeded its retained map budget: %v bytes=%d", err, memo.bytes)
	}
	if page := memo.at(1); !page.contains(1, 1) || page.contains(2, 1) {
		t.Fatal("failed merge changed the confirmed proof")
	}
}

func TestReplayMemoBudgetAndScannerReset(t *testing.T) {
	for _, budget := range []int64{1, 512, 576, 1024, 2048} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{
			MatchMode: FindAllNonOverlapping, EnableDFA: true,
			Limits: Limits{MaxReplayBytes: budget},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		scanErr := s.ScanBytes(bytes.Repeat([]byte("a"), 1024), true, nil)
		if !errors.Is(scanErr, ErrResourceLimit) || s.Stats().ReplayBytes > budget {
			t.Fatalf("missing/broken proof limit %d: %v %+v", budget, scanErr, s.Stats())
		}
		if err := s.ScanBytes(nil, true, nil); err != scanErr {
			t.Fatal("proof exhaustion is not sticky")
		}
		s.Reset()
		if stats := s.Stats(); stats.ScanSteps != 0 || stats.ReplayBytes != 0 || stats.ReplayHits != 0 {
			t.Fatalf("Reset retained proof state: %+v", stats)
		}
		if err := s.ScanBytes([]byte("a"), true, nil); err != nil {
			t.Fatalf("Reset did not restore use: %v", err)
		}
	}
	if _, err := CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{
		Limits: Limits{MaxReplayBytes: -1},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatal("negative replay budget accepted")
	}
	// FindAny has no subsequent search, so it needs no failure-proof storage.
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{Limits: Limits{MaxReplayBytes: 1}})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes(bytes.Repeat([]byte("a"), 1024), true, nil); err != nil || s.Stats().ReplayBytes != 0 {
		t.Fatalf("FindAny allocated/limited unnecessary proofs: %v %+v", err, s.Stats())
	}
	// A guaranteed acceptance on the next boundary invalidates evidence
	// before it could ever become a proof, so don't spend its budget.
	p, err = CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{
		MatchMode: FindAllNonOverlapping, EnableDFA: true, Limits: Limits{MaxReplayBytes: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	s = p.NewScanner()
	if err := s.ScanBytes(bytes.Repeat([]byte("a"), 1024), true, nil); err != nil || s.Stats().ReplayBytes != 0 {
		t.Fatalf("recorded provably short-lived evidence: %v %+v", err, s.Stats())
	}
}

func TestReplayMemoLongStreamBound(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a[^X]*z|a`}}, Options{
		MatchMode: FindAllNonOverlapping, EnableDFA: true,
		Limits: Limits{MaxReplayBytes: 32 * 1024, MaxBufferedBytes: 1024},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	data := bytes.Repeat([]byte("a"), 256)
	data = append(data, 'X')
	var count int
	for chunk := 0; chunk < 500; chunk++ {
		if err := s.ScanBytes(data, false, func(Match) bool { count++; return true }); err != nil {
			t.Fatal(err)
		}
	}
	warmBytes := s.Stats().ReplayBytes
	allocs := testing.AllocsPerRun(20, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 || s.Stats().ReplayBytes != warmBytes {
		t.Fatalf("steady-state replay allocations/growth: allocs=%v warm=%d stats=%+v", allocs, warmBytes, s.Stats())
	}
	if err := s.ScanBytes(nil, true, nil); err != nil || count != 256*500 {
		t.Fatalf("long stream lost matches: %d %v", count, err)
	}
	stats := s.Stats()
	if stats.ReplayBytes > 32*1024 || len(s.ordered.replay.dead) > 1 || len(s.ordered.replay.pending) != 0 {
		t.Fatalf("stream retains unbounded proofs: %+v", stats)
	}
	if stats.ScanSteps > uint64(8*len(data)*500) {
		t.Fatalf("long stream repeated suffixes: %+v", stats)
	}
}

func BenchmarkOrderedReplayAdversarial(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		for _, size := range []int{1024, 4096, 16384} {
			b.Run(fmt.Sprintf("dfa=%t/n=%d", enabled, size), func(b *testing.B) {
				p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{
					MatchMode: FindAllNonOverlapping, EnableDFA: enabled,
				})
				if err != nil {
					b.Fatal(err)
				}
				data := bytes.Repeat([]byte("a"), size)
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					s := p.NewScanner()
					if err := s.ScanBytes(data, true, nil); err != nil {
						b.Fatal(err)
					}
					if stats := s.Stats(); stats.ScanSteps > uint64(8*size+32) {
						b.Fatal("work bound violated")
					}
				}
			})
		}
	}
}
