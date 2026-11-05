package acregexp

import (
	"bytes"
	"reflect"
	"testing"
)

func TestOrderedCacheReusesIndependentFilteredEdges(t *testing.T) {
	for _, density := range []string{"dense", "atoms"} {
		p, err := CompileSet(scaleMatrixRules(10), Options{
			EnableWM: true, EnableDFA: true, MatchMode: FindAllNonOverlapping,
		})
		if err != nil {
			t.Fatal(err)
		}
		data, want := scaleMatrixInput(10, 128, density)
		s := p.NewScanner()
		for warm := 0; warm < 4; warm++ {
			if err := s.ScanBytes(data, false, nil); err != nil {
				t.Fatal(err)
			}
		}
		before := s.Stats()
		var got []Match
		if err := s.ScanBytes(data, false, func(m Match) bool {
			got = append(got, m)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		for i := range want {
			want[i].Start += int64(4 * len(data))
			want[i].End += int64(4 * len(data))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("density=%s got=%v want=%v", density, got, want)
		}
		after := s.Stats()
		if density == "atoms" && after.DFAHits-before.DFAHits < 128 {
			t.Fatalf("density=%s certified empty self-loops still bypass the cache: hits=%d visits=%d",
				density, after.DFAHits-before.DFAHits, after.NFAStateVisits-before.NFAStateVisits)
		}
		if after.DFAFrozen || after.DFABytes != before.DFABytes || after.DFAMisses != before.DFAMisses {
			t.Fatal("fixture is not a stable, actively reused warm cache")
		}
		if allocs := testing.AllocsPerRun(20, func() {
			if err := s.ScanBytes(data, false, nil); err != nil {
				t.Fatal(err)
			}
		}); allocs != 0 {
			t.Fatalf("filtered warm transitions allocate: %f", allocs)
		}
		s.Reset()
		if stats := s.Stats(); stats.DFAHits != 0 || stats.DFAMisses != 0 || stats.DFAFrozen {
			t.Fatal("Reset retained filtered self-loop counters")
		}
	}
}

func TestOrderedFilteredEdgesDoNotGrowSubsetTables(t *testing.T) {
	for _, count := range []int{10, 100} {
		for _, density := range []string{"dense", "atoms"} {
			var stats [2]ScannerStats
			for variant := range stats {
				p, err := CompileSet(scaleMatrixRules(count), Options{
					EnableWM: true, EnableDFA: true, MatchMode: FindAllNonOverlapping,
				})
				if err != nil {
					t.Fatal(err)
				}
				if variant == 0 {
					// Missing certificates disable only the new exception.
					p.ordered.prefix.firstMask = [4]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
				}
				data, want := scaleMatrixInput(count, 128, density)
				s := p.NewScanner()
				for block := 0; block < 5; block++ {
					var got []Match
					err := s.ScanBytes(data, false, func(m Match) bool {
						m.Start -= int64(block * len(data))
						m.End -= int64(block * len(data))
						got = append(got, m)
						return true
					})
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%d density=%s block=%d got=%v want=%v err=%v",
							count, density, block, got, want, err)
					}
				}
				stats[variant] = s.Stats()
			}
			before, after := stats[0], stats[1]
			if before.DFAFrozen || after.DFAFrozen || after.DFAStates != before.DFAStates ||
				after.DFAColdStates != before.DFAColdStates || after.DFADeferred != before.DFADeferred ||
				after.DFABytes < before.DFABytes || after.DFABytes-before.DFABytes > 256*96 {
				t.Fatalf("rules=%d density=%s empty self-loops grew subset tables: before=%+v after=%+v",
					count, density, before, after)
			}
		}
	}
}

func TestOrderedFilteredFirstByteCertificate(t *testing.T) {
	p, err := CompileSet(scaleMatrixRules(10), Options{EnableWM: true, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	index := p.ordered.prefix
	for value := 0; value < 256; value++ {
		if (index.firstMask[value/64]&(uint64(1)<<uint(value%64)) != 0) != (value == 'q') {
			t.Fatal("certified first-byte union does not cover exactly the rule starts")
		}
	}
	for _, status := range []LiteralProofStatus{LiteralUnproven, LiteralProofLimit} {
		analyses := p.Explain()
		analyses[0].FirstSetProof.Status = status
		fallback := compilePrefixIndex(analyses, p.options, p.db)
		for _, word := range fallback.firstMask {
			if word != ^uint64(0) {
				t.Fatal("missing certificate did not disable filtered transition reuse")
			}
		}
	}
	for _, budget := range []int64{4096, 8192, 16384} {
		bounded, err := CompileSet(scaleMatrixRules(10), Options{EnableWM: true, EnableDFA: true,
			Limits: Limits{MaxACBytes: budget}, MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		data, want := scaleMatrixInput(10, 8, "dense")
		got, s := scanGateChunks(t, bounded, data, 7)
		if !reflect.DeepEqual(got, want) || s.Stats().PrefilterBytes > budget {
			t.Fatal("certified union exceeded the shared AC budget or changed results")
		}
	}
}
func TestOrderedFilteredCacheDifferential(t *testing.T) {
	cases := []struct {
		rules []Rule
		text  string
	}{
		{[]Rule{{Expr: `q[ab]{0,2}longneedle`}}, "qqqlongneedlX qalongneedle qblongneedle "},
		{[]Rule{{ID: 9, Expr: `q[ab]{0,2}longneedle`, Priority: 1},
			{ID: 2, Expr: `q[ab]{0,2}longneedle`},
			{ID: 1, Expr: `q[ab]{0,2}longsouth`}}, "qqqlongneedlX qalongneedle qblongsouth "},
		{[]Rule{{ID: 1, Expr: `q[ab]{0,2}longneedle.*?END`},
			{ID: 2, Expr: `x*?`, Priority: 1}}, "qqqlongneedlX qalongneedle xxEND qablongneedle "},
		{[]Rule{{Expr: `q[ab]{0,2}\Klongneedle`}}, "qqqlongneedlX qalongneedle "},
		{[]Rule{{Expr: `(?m:^q[ab]{0,2}longneedle$)`}}, "qqqlongneedlX\nqalongneedle\n"},
		{[]Rule{{ID: 1, Expr: `(*UTF8)é[界]{0,2}longneedle`},
			{ID: 2, Expr: `\xA9[ab]{0,2}longneedle`}}, "é界longneedle éalongneedle élongneedle "},
	}
	for _, tc := range cases {
		data := bytes.Repeat([]byte(tc.text), 8)
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(tc.rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, threshold := range []uint32{1, 3, 7} {
				for _, budget := range []int64{4096, 8192, 1 << 20} {
					p, err := CompileSet(tc.rules, Options{EnableWM: true, EnableDFA: true,
						DFAPromoteAfter: threshold, MatchMode: mode,
						Limits: Limits{MaxDFABytes: budget, MaxDFAStates: 64}})
					if err != nil {
						t.Fatal(err)
					}
					for _, width := range []int{-1, 0, 1, 7, 63, 64, 65} {
						got, s := scanGateChunks(t, p, data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("rules=%v mode=%d threshold=%d budget=%d width=%d got=%v want=%v",
								tc.rules, mode, threshold, budget, width, got, want)
						}
						if stats := s.Stats(); stats.DFABytes > budget ||
							stats.DFAStates+stats.DFAColdStates > 64 {
							t.Fatal("joint optimizer exceeded cache limits")
						}
					}
				}
			}
		}
	}
}

func FuzzFilteredOrderedCacheDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2}, []byte("qqqlongneedlX qalongneedle "), uint8(0), uint8(0))
	f.Add([]byte{3, 0, 0}, []byte{0, 255, 'q'}, uint8(3), uint8(7))
	f.Fuzz(func(t *testing.T, choices, data []byte, policy, width uint8) {
		if len(choices) < 3 || len(data) > 384 {
			return
		}
		catalog := []string{`q[ab]{0,2}longneedle`, `q[ab]{0,2}longsouth`,
			`longkeyword00[a-z]+`, `\xFF[ab]{0,2}longneedle`, `q[ab]{0,2}longneedle.*?END`,
			`[a-z]+Z`, `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`, `q[ab]{0,2}\Klongneedle`}
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Priority: int(choices[i] % 3),
				Expr: catalog[int(choices[i])%len(catalog)]}
		}
		payload := append(append([]byte(nil), data...), []byte("qqqlongneedlX qalongneedle qablongsouth END longkeyword00tail ")...)
		payload = bytes.Repeat(payload, 3)
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, payload, 0)
			thresholds := []uint32{1, 3, 7}
			p, err := CompileSet(rules, Options{EnableWM: policy&4 != 0, EnableDFA: true,
				DFAPromoteAfter: thresholds[int(policy)%len(thresholds)], MatchMode: mode,
				Limits: Limits{MaxDFAStates: 1 + int(width%64), MaxDFABytes: 4096 << (policy % 6)}})
			if err != nil {
				t.Fatal(err)
			}
			got, s := scanGateChunks(t, p, payload, int(width%67)-1)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rules=%v policy=%d width=%d data=%x got=%v want=%v",
					rules, policy, width, data, got, want)
			}
			if stats := s.Stats(); stats.DFABytes > p.options.Limits.MaxDFABytes ||
				stats.DFAStates+stats.DFAColdStates > p.options.Limits.MaxDFAStates {
				t.Fatal("filtered cache exceeded shared limits")
			}
		}
	})
}
