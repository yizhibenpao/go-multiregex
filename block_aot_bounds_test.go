package acregexp

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func blockAOTTestLiteralDatabase(t testing.TB, expressions []Expression) *Database {
	t.Helper()
	var literals [][]byte
	var ids []uint32
	var flags []Flags
	for _, e := range expressions {
		literals = append(literals, []byte(e.Pattern))
		ids = append(ids, e.ID)
		flags = append(flags, e.Flags & ^FlagLiteral)
	}
	db, err := CompileLiteralMulti(literals, ids, flags, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestBlockAOTIndependentBudgets(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{
		{ID: 11, Pattern: `[a-z]~[x-z]+`}, {ID: 12, Pattern: `b~y.*tail`},
	})
	_, base := blockAOTTestPlan(t, db, BlockAOTOptions{})
	for name, test := range map[string]struct {
		options BlockAOTOptions
		reason  string
	}{
		"patterns":    {BlockAOTOptions{MaxPatterns: 1}, "input pattern budget"},
		"total-proof": {BlockAOTOptions{MaxProofTotalWork: 1}, "total proof work budget"},
		"plan":        {BlockAOTOptions{MaxPlanBytes: base.PlanBytes - 1}, "plan byte budget"},
		"hit-count":   {BlockAOTOptions{MaxDFAStates: 1}, "DFA state budget before minimization"},
	} {
		t.Run(name, func(t *testing.T) {
			p, r, err := CompileBlockAOT(context.Background(), db, test.options)
			if p != nil || err != nil || r.FallbackReason != test.reason {
				t.Fatalf("plan=%v error=%v reason=%q want=%q", p != nil, err, r.FallbackReason, test.reason)
			}
		})
	}
	p, r := blockAOTTestPlan(t, db, BlockAOTOptions{MaxPlanBytes: base.PlanBytes})
	if r.PlanBytes != base.PlanBytes || !p.AnyString("b~ytail") {
		t.Fatal("exact final-plan budget should pass")
	}
	o, b := blockAOTTestBudget(t)
	o.MaxDFAStates = 1
	if raw := blockAOTDeterminize(&blockAOTGraph{}, o, b); raw != nil || b.bytes != 0 || b.reason != "DFA state budget before minimization" {
		t.Fatalf("pre-minimization limit was not checked before allocation: %v %+v", raw != nil, b)
	}
	for _, options := range []BlockAOTOptions{
		{MaxPlanBytes: -1}, {MaxProofTotalWork: -1}, {MaxPatterns: -1}, {MaxDFAStates: 65537},
	} {
		_, _, err := CompileBlockAOT(nil, db, options)
		if !errors.Is(err, ErrInvalidCompileOptions) {
			t.Fatalf("invalid option not rejected: %+v %v", options, err)
		}
	}
}

func TestBlockAOTFastInheritedOutputsPreflight(t *testing.T) {
	var expressions []Expression
	for i := 0; i < 96; i++ {
		expressions = append(expressions, Expression{ID: uint32(i), Pattern: "A", Flags: FlagLiteral | FlagCaseless})
	}
	expressions = append(expressions, Expression{ID: 1000, Pattern: strings.Repeat("A", 512), Flags: FlagLiteral | FlagCaseless})
	db := blockAOTTestLiteralDatabase(t, expressions)
	actualOutputs := 0
	for _, node := range db.ac.nodes {
		actualOutputs += len(node.Output)
	}
	if actualOutputs <= len(expressions)*100 {
		t.Fatal("adversarial fixture did not expand failure-chain outputs")
	}
	for _, kind := range []string{"bytes", "work", "states"} {
		o, b := blockAOTTestBudget(t)
		switch kind {
		case "bytes":
			b.maxBytes = 128 << 10
		case "work":
			b.maxWork = 1000
		case "states":
			o.MaxInputStates = 128
		}
		if blockAOTValidateFast(db, o, b) || b.err != nil || b.reason == "" || b.bytes != 0 {
			t.Fatalf("Fast preflight %s: %v %q bytes=%d", kind, b.err, b.reason, b.bytes)
		}
		t.Logf("Fast preflight %s: source_nodes=%d inherited_outputs=%d reason=%q work=%d reserved=%d",
			kind, len(db.ac.nodes), actualOutputs, b.reason, b.work, b.peak)
	}
	o, b := blockAOTTestBudget(t)
	if !blockAOTValidateFast(db, o, b) {
		t.Fatalf("valid Fast canonical rebuild: %v %s", b.err, b.reason)
	}
	// A source that underreports its nodes cannot bypass the independent
	// literal-derived preflight: this is rejected on budget before rebuilding.
	db.ac.nodes = db.ac.nodes[:1]
	o, b = blockAOTTestBudget(t)
	b.maxBytes = 128 << 10
	if blockAOTValidateFast(db, o, b) || b.err != nil || b.reason != "compiler byte budget" {
		t.Fatalf("source self-report used as allocation bound: %v %q", b.err, b.reason)
	}
}

func TestBlockAOTFastFoldAllBytes(t *testing.T) {
	for _, caseless := range []bool{false, true} {
		flags := FlagLiteral
		if caseless {
			flags |= FlagCaseless
		}
		db := blockAOTTestLiteralDatabase(t, []Expression{
			{ID: 7, Pattern: "\xC0\xB5K", Flags: flags}, {ID: 11, Pattern: "Ab", Flags: flags},
		})
		p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
		g, raw, _ := blockAOTTestRebuild(t, db, &r)
		blockAOTAssertRawOracle(t, db, g, raw)
		var inputs []string
		for c := 0; c < 256; c++ {
			b := string([]byte{byte(c)})
			inputs = append(inputs, b+"b", b+"\xB5k", "\xC0"+b+"K", "\xE0\xB5"+b)
		}
		blockAOTCheck(t, db, p, inputs, true)
	}
}

func TestBlockAOTRuleMutationsRecompile(t *testing.T) {
	original := []Expression{
		{ID: 700, Pattern: `[a-m]~[x-z]+`}, {ID: 17, Pattern: `[n-z]~[x-z]+`},
		{ID: 300, Pattern: `b~y.*tail`},
	}
	db := blockAOTTestDatabase(t, original)
	oldPlan, oldReport := blockAOTTestPlan(t, db, BlockAOTOptions{})
	for name, expressions := range map[string][]Expression{
		"remove-source": {original[1], original[2]},
		"remove-both":   {original[2]},
		"narrow-class":  {{ID: 700, Pattern: `[a-l]~[x-z]+`}, original[1], original[2]},
		"add-anchors":   {{ID: 700, Pattern: `(?m)^[a-m]~[x-z]+$`}, original[1], original[2]},
		"add-rule":      {original[0], original[1], original[2], {ID: 101, Pattern: `BRAND_NEW`, Flags: FlagLiteral}},
		"rename-id":     {{ID: 999, Pattern: original[0].Pattern}, original[1], original[2]},
	} {
		t.Run(name, func(t *testing.T) {
			db := blockAOTTestDatabase(t, expressions)
			before, err := db.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
			for _, id := range r.WitnessSourceIDs {
				if !slices.ContainsFunc(expressions, func(e Expression) bool { return e.ID == id }) {
					t.Fatalf("stale sufficient-match source ID %d", id)
				}
			}
			inputs := []string{"", "m~x", "!a~x!", "n~z", "b~ytail", "BRAND_NEW", "\na~x\n", "a~w", "m~x\x00"}
			blockAOTEnumerate([]byte{'a', 'n', '~', 'x', '\n', 0, 255}, 4, func(s string) { inputs = append(inputs, s) })
			blockAOTCheck(t, db, p, inputs, true)
			if name != "add-rule" && blockAOTVerifyWitnesses(db, &oldReport) {
				t.Fatal("old sufficient-match certificate accepted after source graph mutation")
			}
			switch name {
			case "narrow-class":
				if !oldPlan.AnyString("m~x") || p.AnyString("m~x") {
					t.Fatal("changed character class reused old proof")
				}
			case "add-anchors":
				if !oldPlan.AnyString("!a~x!") || p.AnyString("!a~x!") {
					t.Fatal("new anchors reused an assertion-free proof")
				}
			case "add-rule":
				if oldPlan.AnyString("BRAND_NEW") || !p.AnyString("BRAND_NEW") {
					t.Fatal("new rule was omitted from recompiled whole-library plan")
				}
			}
			after, err := db.MarshalBinary()
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("source v8 database changed: %v", err)
			}
		})
	}
}

func TestBlockAOTCancellationAtReturn(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{{ID: 1, Pattern: `(?m)^a+$`}, {ID: 2, Pattern: `[x-z]+q`}})
	counter := &blockAOTCancelContext{after: int(^uint(0) >> 1)}
	if p, _, err := CompileBlockAOT(counter, db, BlockAOTOptions{}); p == nil || err != nil {
		t.Fatalf("counting context: %v", err)
	}
	for _, after := range []int{counter.calls / 4, counter.calls / 2, counter.calls - 1, counter.calls} {
		ctx := &blockAOTCancelContext{after: after}
		p, _, err := CompileBlockAOT(ctx, db, BlockAOTOptions{})
		if p != nil || !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation at check %d/%d: p=%v error=%v", after, counter.calls, p != nil, err)
		}
	}
	ctx := &blockAOTCancelContext{after: 1}
	p, _, err := CompileBlockAOT(ctx, nil, BlockAOTOptions{MaxBytes: -1})
	if p != nil || !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost at invalid-option return: %v", err)
	}
}

func TestBlockAOT256ClassesAndWideOffsets(t *testing.T) {
	var expressions []Expression
	for c := 0; c < 256; c++ {
		expressions = append(expressions, Expression{ID: uint32(c), Pattern: string([]byte{byte(c), byte(c), '!'}), Flags: FlagLiteral})
	}
	db := blockAOTTestLiteralDatabase(t, expressions)
	p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
	if p.classCount != 256 || len(p.next) <= 65536 {
		t.Fatalf("fixture does not exercise widened offsets: classes=%d states=%d cells=%d", p.classCount, len(p.eof), len(p.next))
	}
	var inputs []string
	for c := 0; c < 256; c++ {
		inputs = append(inputs, string([]byte{byte(c), byte(c), '!'}), string([]byte{byte(c), byte(c ^ 1), '!'}))
	}
	blockAOTCheck(t, db, p, inputs, true)
	t.Logf("all byte classes and widened row offsets: classes=%d raw=%d minimized=%d cells=%d", r.ByteClasses, r.DFAStates, r.MinimizedStates, len(p.next))
}
