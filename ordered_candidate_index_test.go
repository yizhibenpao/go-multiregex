package acregexp

import (
	"reflect"
	"testing"
	"unicode/utf8"
)

func TestOrderedCandidateIndexDifferential(t *testing.T) {
	rules := []Rule{
		{ID: 10, Expr: `[0-9][A-Z]+`, Priority: 2},
		{ID: 20, Expr: `x+`, Priority: 1},
		{ID: 30, Expr: `foo|bar`, Priority: 3},
	}
	data := []byte("xxxxxxxxxxxxxxxx 7ABC xx foo 9Z")
	off, err := CompileSet(rules, Options{
		MatchMode:        FindAllNonOverlapping,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	on, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if on.ordered == nil || on.ordered.candidates == nil {
		t.Fatal("ordered candidate index was not built")
	}
	if on.executionPlan.EstimatedIndexBytes <= off.executionPlan.EstimatedIndexBytes {
		t.Fatalf("candidate index was not charged: on=%d off=%d",
			on.executionPlan.EstimatedIndexBytes, off.executionPlan.EstimatedIndexBytes)
	}
	want, _ := scanPlanChunks(t, off, data, 3)
	got, scanner := scanPlanChunks(t, on, data, 3)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidate index changed matches: got=%v want=%v", got, want)
	}
	if scanner.Stats().FirstSetSkipped == 0 {
		t.Fatal("candidate index did not record skipped first-set roots")
	}
}

func TestOrderedCandidateIndexKeepsConservativeModes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []Rule
		opts  Options
	}{
		{
			name:  "disabled",
			rules: []Rule{{Expr: `[0-9][A-Z]+`}},
			opts:  Options{DisablePrefilter: true},
		},
		{
			name:  "mixed",
			rules: []Rule{{ID: 1, Expr: `(*UTF8)é+`}, {ID: 2, Expr: `x+`}},
			opts:  Options{InputMode: ByteMode},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := CompileSet(tc.rules, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if p.ordered == nil || p.ordered.candidates != nil {
				t.Fatal("candidate index escaped its conservative eligibility")
			}
		})
	}
}

func TestOrderedCandidateIndexUTF8Differential(t *testing.T) {
	rules := []Rule{
		{ID: 10, Expr: `é+`, Priority: 2},
		{ID: 20, Expr: `界+`, Priority: 1},
		{ID: 30, Expr: `[0-9]+`, Priority: 3},
		{ID: 40, Expr: `x+`, Priority: 4},
	}
	data := []byte("xx abc éé 界汉界 79 x界 éx")
	off, err := CompileSet(rules, Options{
		InputMode:        UTF8Mode,
		MatchMode:        FindAllNonOverlapping,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	on, err := CompileSet(rules, Options{
		InputMode: UTF8Mode,
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	if on.ordered == nil || on.ordered.candidates == nil {
		t.Fatal("UTF-8 ordered candidate index was not built")
	}
	if !on.ordered.candidates.utf8 {
		t.Fatal("UTF-8 ordered candidate index lost its input mode")
	}
	want, _ := scanPlanChunks(t, off, data, 0)
	for _, width := range []int{1, 2, 3, 5, 7} {
		got, scanner := scanPlanChunks(t, on, data, width)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("width=%d candidate index changed matches: got=%v want=%v",
				width, got, want)
		}
		if scanner.Stats().FirstSetSkipped == 0 {
			t.Fatalf("width=%d candidate index did not record skipped first-set roots",
				width)
		}
	}
}

func TestOrderedCandidateIndexHonorsACBudget(t *testing.T) {
	rules := []Rule{
		{ID: 10, Expr: `[0-9][A-Z]+`, Priority: 2},
		{ID: 20, Expr: `x+`, Priority: 1},
		{ID: 30, Expr: `foo|bar`, Priority: 3},
	}
	full, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if full.ordered == nil || full.ordered.candidates == nil ||
		full.ordered.first == nil {
		t.Fatal("candidate budget fixture did not build its indexes")
	}
	withoutCandidate := estimateACBytes(full.db.ac) +
		full.ordered.first.bytes
	for _, index := range []*prefixIndex{full.ordered.prefix, full.ordered.gate} {
		if index != nil {
			withoutCandidate += index.bytes
		}
	}
	limit := withoutCandidate + full.ordered.candidates.bytes/2
	limited, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		Limits: Limits{
			MaxACBytes: limit,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if limited.ordered == nil || limited.ordered.first == nil {
		t.Fatal("AC budget disabled the first-set index before the candidate index")
	}
	if limited.ordered.candidates != nil {
		t.Fatalf("candidate index exceeded MaxACBytes=%d", limit)
	}
}

func TestOrderedCandidateIndexIntersectsPrefixCandidates(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `[0-9][A-Z]+`, Priority: 1},
		{ID: 2, Expr: `abcdefghij[0-9]+`, Priority: 2},
	}
	data := []byte("noise 7AZ noise abcdefghij99 tail 8B")
	off, err := CompileSet(rules, Options{
		MatchMode:        FindAllNonOverlapping,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	on, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if on.ordered == nil || on.ordered.candidates == nil ||
		on.ordered.prefix == nil || on.ordered.prefix.rootRanks == nil {
		t.Fatal("prefix/candidate intersection fixture did not build its indexes")
	}
	want, _ := scanPlanChunks(t, off, data, 2)
	got, scanner := scanPlanChunks(t, on, data, 2)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("prefix/candidate intersection changed matches: got=%v want=%v",
			got, want)
	}
	if scanner.Stats().PrefilterSkipped == 0 ||
		scanner.Stats().FirstSetSkipped == 0 {
		t.Fatalf("prefix/candidate intersection did not skip both filters: %+v",
			scanner.Stats())
	}
}

func TestUTF8LeadRangeMatchesValidRunes(t *testing.T) {
	var wantLo, wantHi [256]rune
	var wantOK [256]bool
	for value := rune(0); value <= utf8.MaxRune; value++ {
		if value >= 0xd800 && value <= 0xdfff {
			continue
		}
		var encoded [utf8.UTFMax]byte
		utf8.EncodeRune(encoded[:], value)
		lead := encoded[0]
		if !wantOK[lead] || value < wantLo[lead] {
			wantLo[lead] = value
		}
		if !wantOK[lead] || value > wantHi[lead] {
			wantHi[lead] = value
		}
		wantOK[lead] = true
	}
	for value := 0; value < 256; value++ {
		lo, hi, ok := utf8LeadRange(byte(value))
		if ok != wantOK[value] ||
			ok && (lo != wantLo[value] || hi != wantHi[value]) {
			t.Fatalf("lead 0x%02x: got (%#x,%#x,%t), want (%#x,%#x,%t)",
				value, lo, hi, ok, wantLo[value], wantHi[value], wantOK[value])
		}
	}
}
