package acregexp

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

func TestOrderedResetReusesSmallDFAStorage(t *testing.T) {
	rules := make([]Rule, 100)
	for i := range rules {
		rules[i] = Rule{
			ID:       uint32(i + 1),
			Priority: i % 7,
			Expr:     fmt.Sprintf(`release-reset-%04dZ[ab]?`, i),
		}
	}
	p, err := CompileSet(rules, Options{
		MatchMode:        FindAllNonOverlapping,
		EnableDFA:        true,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	input := bytes.Repeat([]byte("x"), 64<<10)
	if err := s.ScanBytes(input, true, nil); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(20, func() {
		s.Reset()
		if err := s.ScanBytes(input, true, nil); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 3 {
		t.Fatalf("Reset/ScanBytes retained avoidable optimizer allocations: %v", allocs)
	}
	stats := s.Stats()
	if !stats.DFAEligible || stats.DFAFrozen || stats.DFAHits == 0 {
		t.Fatalf("small cache did not remain reusable after Reset: %+v", stats)
	}
}

func TestOrderedResetLongSoak(t *testing.T) {
	if os.Getenv("ACREGEXP_RESET_SOAK") != "1" {
		t.Skip("set ACREGEXP_RESET_SOAK=1 for the 10000-reset scanner soak")
	}
	rules := make([]Rule, 100)
	for i := range rules {
		rules[i] = Rule{
			ID:       uint32(i + 1),
			Priority: i % 7,
			Expr:     fmt.Sprintf(`release-reset-%04dZ[ab]?`, i),
		}
	}
	p, err := CompileSet(rules, Options{
		MatchMode:        FindAllNonOverlapping,
		EnableDFA:        true,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	input := bytes.Repeat([]byte("x"), 4<<10)
	if err := s.ScanBytes(input, true, nil); err != nil {
		t.Fatal(err)
	}
	warmCaps := []int{
		cap(s.ordered.raw),
		cap(s.ordered.next),
		cap(s.ordered.closure),
		cap(s.ordered.stack),
		cap(s.ordered.seen),
	}
	for i := 0; i < 10000; i++ {
		s.Reset()
		if err := s.ScanBytes(input, true, nil); err != nil {
			t.Fatalf("iteration %d: %v", i+1, err)
		}
	}
	gotCaps := []int{
		cap(s.ordered.raw),
		cap(s.ordered.next),
		cap(s.ordered.closure),
		cap(s.ordered.stack),
		cap(s.ordered.seen),
	}
	if !equalInts(gotCaps, warmCaps) {
		t.Fatalf("workspace grew during reset soak: warm=%v got=%v", warmCaps, gotCaps)
	}
	stats := s.Stats()
	if !stats.DFAEligible || stats.DFAFrozen || stats.DFAHits == 0 {
		t.Fatalf("DFA did not remain reusable after reset soak: %+v", stats)
	}
	t.Logf("10000 resets/scans; workspace capacities=%v; stats=%+v", gotCaps, stats)
}

func equalInts(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
