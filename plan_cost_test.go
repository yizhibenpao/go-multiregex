package acregexp

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestActivationPlannerExploresPastPrefix(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `q[ab]{0,2}longneedle`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := p.Explain()[0]
	if !a.WindowActive || a.PrefixActive {
		t.Fatal("planner stopped at the one-byte prefix instead of comparing the stronger proved window")
	}
}

func TestActivationPlannerExploresLaterClause(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := p.Explain()[0]
	if !a.ClauseActive || !a.Activation.Clause || a.Activation.ProofIndex == 0 ||
		a.Activation.SelectivityBits <= 60 {
		t.Fatalf("later selective clause not selected: %+v proofs=%+v", a.Activation, a.ClauseProofs)
	}
	for _, atom := range a.ClauseProofs[a.Activation.ProofIndex].Atoms {
		if len(a.GuardAtoms[atom]) < 9 {
			t.Fatal("runtime choice still uses the first short clause")
		}
	}
}

func TestActivationUniformModelAndStableTies(t *testing.T) {
	for length := 1; length <= 16; length++ {
		for span := 1; span <= 4096; span++ {
			p := singletonActivation(AnchorFiniteWindow, 0, length, length+span-1)
			want := int(math.Floor(float64(length*8) - math.Log2(float64(span))))
			if p.SelectivityBits != want || p.CandidateSpan != span {
				t.Fatalf("length=%d span=%d estimate=%+v want=%d", length, span, p, want)
			}
		}
	}
	literals := []Literal{[]byte("abcd"), []byte("abcdefgh")}
	p := clauseActivation(1, &GuardClauseProof{Atoms: []uint32{0, 1}, MaxEnd: 12}, literals)
	if p.SelectivityBits != 28 || p.CandidateSpan != 9 || p.Lookahead != 12 ||
		p.LiteralBytes != 12 || p.Members != 2 {
		t.Fatalf("variable-length union bound: %+v", p)
	}
	base := ActivationPlan{Kind: AnchorFiniteWindow, SelectivityBits: 10,
		CandidateSpan: 2, Lookahead: 8, LiteralBytes: 10, Members: 2}
	for _, field := range []string{"bits", "span", "lookahead", "bytes", "members"} {
		better := base
		switch field {
		case "bits":
			better.SelectivityBits++
		case "span":
			better.CandidateSpan--
		case "lookahead":
			better.Lookahead--
		case "bytes":
			better.LiteralBytes--
		case "members":
			better.Members--
		}
		if !betterActivation(better, base) || betterActivation(base, better) {
			t.Fatalf("incorrect cost order for %s", field)
		}
	}
	if betterActivation(base, base) || betterActivation(ActivationPlan{}, base) {
		t.Fatal("exact ties are not stable")
	}
	a := RuleAnalysis{
		FixedPrefix: []byte("ab"), PrefixProof: LiteralProof{Status: LiteralProven},
		WindowProofs: []LiteralWindowProof{{LiteralProof: LiteralProof{Literal: []byte("ab"),
			Status: LiteralProven}, MaxEnd: 2}},
	}
	if got := selectActivation(&a, 2); got.Kind != AnchorPrefix || got.ProofIndex != -1 {
		t.Fatal("equivalent window displaced an exact prefix")
	}
	a = RuleAnalysis{WindowProofs: []LiteralWindowProof{{LiteralProof: LiteralProof{
		Literal: []byte("a"), Status: LiteralProven}, MaxEnd: 256}}}
	if selectActivation(&a, 256).Kind != AnchorNone || selectActivation(&a, 1).Kind != AnchorNone {
		t.Fatal("unprofitable or out-of-window certificate was activated")
	}
	a.WindowProofs[0].Status = LiteralUnproven
	a.WindowProofs[0].MaxEnd = 1
	if selectActivation(&a, 256).Kind != AnchorNone {
		t.Fatal("cost estimate was used instead of a necessity certificate")
	}
}

func TestActivationChosenProofAndGateIdentity(t *testing.T) {
	a := RuleAnalysis{
		WindowActive: true, Activation: ActivationPlan{Kind: AnchorFiniteWindow, ProofIndex: 1},
		WindowProofs: []LiteralWindowProof{
			{LiteralProof: LiteralProof{Literal: []byte("a"), Status: LiteralProven}, MaxEnd: 1},
			{LiteralProof: LiteralProof{Literal: []byte("longneedle"), Status: LiteralProven}, MaxEnd: 12},
		},
		GuardAtoms: []Literal{[]byte("a"), []byte("longneedle")},
		GateProof:  RuleGateProof{Atoms: []uint32{0}, Status: LiteralProven},
	}
	if sameGateAnchor(&a) {
		t.Fatal("an unselected window suppressed a complementary gate")
	}
	a.GateProof.Atoms[0] = 1
	if !sameGateAnchor(&a) {
		t.Fatal("selected singleton gate was not deduplicated")
	}
	a.WindowActive, a.ClauseActive, a.Activation.Clause = false, true, true
	a.ClauseProofs = []GuardClauseProof{{Atoms: []uint32{0}, Status: LiteralProven},
		{Atoms: []uint32{0, 1}, Status: LiteralProven}}
	a.GateProof.Atoms = []uint32{0, 1}
	if !sameGateAnchor(&a) || provedGuardClause(&a) != &a.ClauseProofs[1] {
		t.Fatal("clause consumer ignored the chosen proof index")
	}
}

func TestActivationPlannerDifferentialWorkAndBudgets(t *testing.T) {
	cases := []struct {
		rules []Rule
		data  []byte
	}{
		{[]Rule{{ID: 1, Expr: `q[ab]{0,2}longneedle`}},
			[]byte("qqqqqlongneedle qalongneedle qaablongneedle qablongneedle")},
		{[]Rule{{ID: 1, Expr: `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`}},
			[]byte("aaaa bbbbb aa12longnorth bb3longsouth aalongnorth")},
		{[]Rule{{ID: 1, Expr: `q[ab]{0,2}\Klongneedle`}, {ID: 2, Expr: `x*?`, Priority: 1}},
			[]byte("qalongneedle qlongneedle xxxx")},
		{[]Rule{{ID: 1, Expr: `q[ab]{0,2}longneedle.*end`}, {ID: 2, Expr: `q+?`, Priority: 1}},
			[]byte("qq qalongneedle end qablongneedle xxx")},
		{[]Rule{{ID: 1, Expr: `(?m:^q[ab]{0,2}longneedle$)`}},
			[]byte("qblongneedle\nqq\nqalongneedle\n")},
		{[]Rule{{ID: 1, Expr: `(*UTF8)é[界]{0,2}longneedle`}, {ID: 2, Expr: `\xA9[ab]{0,2}longneedle`}},
			[]byte("é界longneedle éalongneedle élongneedle")},
		{[]Rule{{ID: 1, Expr: `\xFF[ab]{0,2}longneedle`}},
			[]byte("\xffalongneedle \x00\xffblongneedle")},
	}
	for _, tc := range cases {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(tc.rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, tc.data, 0)
			for _, dfa := range []bool{false, true} {
				for _, limits := range []Limits{{}, {MaxProofStates: 1}, {MaxProofStates: 512},
					{MaxACBytes: 4096}, {MaxActivationWindow: 2},
					{MaxGuardClauses: 1}, {MaxLiteralsPerClause: 1}} {
					p, err := CompileSet(tc.rules, Options{MatchMode: mode, EnableDFA: dfa, EnableWM: true, Limits: limits})
					if err != nil {
						t.Fatal(err)
					}
					for _, a := range p.Explain() {
						limit := limits.MaxProofStates
						if limit == 0 {
							limit = defaultMaxProofStates
						}
						if clauseWork(a) > limit || a.PrefixActive && a.WindowActive ||
							a.ClauseActive && (a.PrefixActive || a.WindowActive) {
							t.Fatalf("invalid or unbounded plan: %+v", a)
						}
					}
					for _, width := range []int{-1, 0, 1, 2, 7} {
						got, _ := scanGateChunks(t, p, tc.data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("rules=%v limits=%+v dfa=%t width=%d got=%v want=%v",
								tc.rules, limits, dfa, width, got, want)
						}
					}
				}
			}
		}
	}
	// A prefix-heavy negative corpus makes the old q-only activation do
	// real NFA work. This checks pruning work, not a wall-clock guarantee.
	rules := []Rule{{Expr: `q[ab]{0,2}longneedle`}}
	small, err := CompileSet(rules, Options{Limits: Limits{MaxBufferedBytes: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if small.Explain()[0].WindowActive || !small.Explain()[0].PrefixActive {
		t.Fatal("buffer allowance did not limit activation lookahead")
	}
	smallData := []byte("xxqalongneedle")
	wantSmall, _ := scanPlanChunks(t, small, smallData, 1)
	if len(wantSmall) != 1 || wantSmall[0].Start != 2 {
		t.Fatal("bounded-lookahead fallback lost the result")
	}
	data := bytes.Repeat([]byte("q"), 4096)
	on, _ := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	off, _ := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, DisablePrefilter: true})
	got, s := scanPlanChunks(t, on, data, 0)
	want, baseline := scanPlanChunks(t, off, data, 0)
	if !reflect.DeepEqual(got, want) || s.Stats().NFAStateVisits*10 >= baseline.Stats().NFAStateVisits {
		t.Fatal("selective planning did not reduce negative-corpus NFA work")
	}
	snapshot := on.Explain()
	snapshot[0].Activation.ProofIndex = 999
	snapshot[0].WindowProofs[0].Literal[0] ^= 1
	if snapshot[0].Activation == on.Explain()[0].Activation ||
		bytes.Equal(snapshot[0].WindowProofs[0].Literal, on.Explain()[0].WindowProofs[0].Literal) {
		t.Fatal("Explain exposed mutable plan or certificate storage")
	}
}

func TestActivationMalformedAndWarmScanning(t *testing.T) {
	for _, utf := range []bool{false, true} {
		expr := `q[ab]{0,2}longneedle`
		if utf {
			expr = `(*UTF8)é[界]{0,2}longneedle`
		}
		for _, disabled := range []bool{false, true} {
			p, err := CompileSet([]Rule{{Expr: expr}}, Options{EnableDFA: true, DisablePrefilter: disabled,
				MatchMode: FindAllNonOverlapping})
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			data := []byte("qqq qalongneedle xxx")
			if utf {
				data = []byte("é界longneedle xxé xx")
			}
			for warm := 0; warm < 4; warm++ {
				if err := s.ScanBytes(data, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			if allocs := testing.AllocsPerRun(20, func() {
				if err := s.ScanBytes(data, false, nil); err != nil {
					t.Fatal(err)
				}
			}); allocs != 0 {
				t.Fatalf("warm plan allocates: utf=%t disabled=%t allocs=%f", utf, disabled, allocs)
			}
			if err := s.ScanBytes([]byte{255}, true, nil); (err != nil) != utf {
				t.Fatal("planning changed malformed UTF-8 validation")
			}
			if utf && s.ScanBytes(nil, true, nil) == nil {
				t.Fatal("invalid UTF-8 was not sticky")
			}
			s.Reset()
			if s.Stats().PrefilterScanned != 0 {
				t.Fatal("Reset retained activation state")
			}
		}
	}
}

func FuzzActivationPlanDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2}, []byte("qalongneedle aa12longnorth bb3longsouth"), uint8(0))
	f.Add([]byte{3, 4, 5}, []byte{255, 0, 'q', 'a', 'b'}, uint8(7))
	f.Fuzz(func(t *testing.T, choices, data []byte, width uint8) {
		if len(choices) < 3 || len(data) > 512 {
			return
		}
		catalog := []string{`q[ab]{0,2}longneedle`, `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`,
			`q[ab]{0,2}\Klongneedle`, `q[ab]{0,2}longneedle.*end`, `a{2,4}x`, `.{0,7}a`,
			`(foo|bar).*end`, `x*?`, `(?m:^q[ab]{0,2}longneedle$)`}
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Expr: catalog[int(choices[i])%len(catalog)], Priority: int(choices[i] % 3)}
		}
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			limits := Limits{MaxProofStates: 1 + 512*int(width%16), MaxACBytes: 4096 + 1024*int64(width%16)}
			p, err := CompileSet(rules, Options{MatchMode: mode, EnableDFA: true, EnableWM: true, Limits: limits})
			if err != nil {
				t.Fatal(err)
			}
			got, _ := scanGateChunks(t, p, data, int(width%17)-1)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rules=%v data=%x got=%v want=%v", rules, data, got, want)
			}
			for _, a := range p.Explain() {
				if clauseWork(a) > limits.MaxProofStates {
					t.Fatal("optional planning exceeded the shared proof budget")
				}
			}
		}
	})
}

func BenchmarkActivationPlan(b *testing.B) {
	for _, clause := range []bool{false, true} {
		for _, dense := range []bool{false, true} {
			expr, negative, positive := `q[ab]{0,2}longneedle`, "q", "qalongneedle "
			if clause {
				expr, negative, positive = `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`, "aabb", "aa12longnorth bb3longsouth "
			}
			b.Run(fmt.Sprintf("clause=%t/dense=%t", clause, dense), func(b *testing.B) {
				p, err := CompileSet([]Rule{{Expr: expr}}, Options{EnableDFA: true, EnableWM: true,
					MatchMode: FindAllNonOverlapping})
				if err != nil {
					b.Fatal(err)
				}
				data := []byte(strings.Repeat(negative, 4096/len(negative)))
				if dense {
					data = []byte(strings.Repeat(positive, 128))
				}
				s := p.NewScanner()
				for warm := 0; warm < 4; warm++ {
					if err := s.ScanBytes(data, false, nil); err != nil {
						b.Fatal(err)
					}
				}
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := s.ScanBytes(data, false, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkCompileActivationPlan(b *testing.B) {
	for _, expr := range []string{`q[ab]{0,2}longneedle`,
		`aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`} {
		b.Run(expr, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := CompileSet([]Rule{{Expr: expr}}, Options{EnableDFA: true, EnableWM: true}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
