package acregexp

import (
	"bytes"
	"context"
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

func blockAOTTestDatabase(t testing.TB, expressions []Expression) *Database {
	t.Helper()
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func blockAOTTestPlan(t testing.TB, db *Database, options BlockAOTOptions) (*BlockAOTPlan, BlockAOTReport) {
	t.Helper()
	plan, report, err := CompileBlockAOT(context.Background(), db, options)
	if err != nil || plan == nil {
		t.Fatalf("CompileBlockAOT: plan=%v reason=%q err=%v", plan != nil, report.FallbackReason, err)
	}
	if !blockAOTVerifyWitnesses(db, &report) {
		t.Fatal("sufficient-match certificate does not replay")
	}
	return plan, report
}

func blockAOTCheck(t testing.TB, db *Database, plan *BlockAOTPlan, inputs []string, scan bool) {
	t.Helper()
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range inputs {
		want, err := db.AnyString(input, scratch)
		if err != nil {
			t.Fatalf("G0 %q: %v", input, err)
		}
		if got := plan.AnyString(input); got != want {
			t.Fatalf("AOT string %q: got=%v want=%v", input, got, want)
		}
		if got := plan.Any([]byte(input)); got != want {
			t.Fatalf("AOT bytes %q: got=%v want=%v", input, got, want)
		}
		other, err := db.Any([]byte(input), scratch)
		if err != nil || other != want {
			t.Fatalf("G0 bytes %q: got=%v err=%v want=%v", input, other, err, want)
		}
		if scan {
			found := false
			if err := db.ScanWithScratch(scratch, []byte(input), func(Match) error { found = true; return nil }); err != nil || found != want {
				t.Fatalf("Scan %q: got=%v err=%v want=%v", input, found, err, want)
			}
		}
	}
}

func blockAOTEnumerate(alphabet []byte, length int, visit func(string)) {
	var data []byte
	var walk func(int)
	walk = func(left int) {
		visit(string(data))
		if left == 0 {
			return
		}
		for _, c := range alphabet {
			data = append(data, c)
			walk(left - 1)
			data = data[:len(data)-1]
		}
	}
	walk(length)
}

func TestBlockAOTExhaustiveAndEOF(t *testing.T) {
	cases := [][]Expression{
		{{ID: 1, Pattern: `(?m)^a+$`}},
		{{ID: 2, Pattern: `(?m)^$`, Flags: FlagAllowEmpty}},
		{{ID: 3, Pattern: `ab|ba`}, {ID: 4, Pattern: `(?m)^b.*a$`, Flags: FlagDotAll}},
		{{ID: 5, Pattern: `(?i:a)[b-c]+`}, {ID: 6, Pattern: `\x00\xff`}},
		{{ID: 7, Pattern: `(?:ab)?c+`}, {ID: 8, Pattern: `[^\n]{2,3}b`}},
		{{ID: 9, Pattern: `(?:a?|b?)*c`}, {ID: 10, Pattern: `(?m)a$\nb`}},
		{{ID: 11, Pattern: `a*`, Flags: FlagAllowEmpty}},
	}
	for i, expressions := range cases {
		t.Run(string(rune('A'+i)), func(t *testing.T) {
			db := blockAOTTestDatabase(t, expressions)
			for _, disabled := range []bool{false, true} {
				plan, _ := blockAOTTestPlan(t, db, BlockAOTOptions{DisableWitnesses: disabled})
				var inputs []string
				blockAOTEnumerate([]byte{'a', 'b', 'c', '\n', '\r', 0, 255}, 4, func(input string) { inputs = append(inputs, input) })
				blockAOTCheck(t, db, plan, inputs, true)
			}
		})
	}
	db := blockAOTTestDatabase(t, []Expression{{ID: 1, Pattern: `(?m)^foo$`}})
	plan, _ := blockAOTTestPlan(t, db, BlockAOTOptions{})
	for input, want := range map[string]bool{
		"": false, "foo": true, "fooX": false, "Xfoo": false,
		"foo\nX": true, "X\nfoo": true, "X\nfoo\r\n": false,
	} {
		if got := plan.AnyString(input); got != want {
			t.Fatalf("EOF versus HIT %q: got=%v want=%v", input, got, want)
		}
	}
}

func TestBlockAOTAutomaticGenericWitnesses(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{
		{ID: 900, Pattern: `[a-m]~[x-z]+`},
		{ID: 800, Pattern: `[n-z]~[x-z]+`},
		{ID: 700, Pattern: `b~y.*tail`},
		{ID: 600, Pattern: `(?m)^c~z$`},
		{ID: 500, Pattern: `q{4,}`},
		{ID: 400, Pattern: `q{6}end`},
		{ID: 300, Pattern: `literal`, Flags: FlagLiteral},
	})
	before, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	plan, report := blockAOTTestPlan(t, db, BlockAOTOptions{})
	if len(report.Witnesses) != 2 || len(report.CoveredIDs) != 6 || len(report.RemainingIDs) != 0 {
		t.Fatalf("generic discovery: witnesses=%d covered=%v remaining=%v", len(report.Witnesses), report.CoveredIDs, report.RemainingIDs)
	}
	blockAOTCheck(t, db, plan, []string{"a~x", "z~z", "q~y", "b~y?tail", "qqqq", "qqq", "literal", "a~w", "\x00a~x\xff"}, true)
	after, err := db.MarshalBinary()
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("source v8 database changed: err=%v", err)
	}
}

func TestBlockAOTNoCartesianMergeAndSourceRedundancy(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{{ID: 5, Pattern: `ab|cd`}})
	plan, report := blockAOTTestPlan(t, db, BlockAOTOptions{})
	if report.Candidates != 2 {
		t.Fatalf("ab|cd has %d candidates", report.Candidates)
	}
	for input, want := range map[string]bool{"ab": true, "cd": true, "ad": false, "cb": false} {
		if plan.AnyString(input) != want {
			t.Fatalf("cartesian overmerge %q", input)
		}
	}
	db = blockAOTTestDatabase(t, []Expression{
		{ID: 1, Pattern: `[a-c]~[x-z]+`},
		{ID: 2, Pattern: `[b-d]~[x-z]+`},
		{ID: 3, Pattern: `[a-d]~[x-z]+`},
		{ID: 4, Pattern: `b~y.*tail`},
	})
	plan, report = blockAOTTestPlan(t, db, BlockAOTOptions{})
	if !reflect.DeepEqual(report.WitnessSourceIDs, []uint32{3}) {
		t.Fatalf("redundant sources retained: %v", report.WitnessSourceIDs)
	}
	blockAOTCheck(t, db, plan, []string{"a~x", "d~z", "e~z", "b~ytail", "ad"}, true)
	tampered := report
	tampered.Paths = append([]BlockAOTPath(nil), report.Paths...)
	p := &tampered.Paths[0]
	p.Start = p.States[len(p.States)-1]
	p.States = []int{p.Start}
	p.Predicates = nil
	if blockAOTVerifyWitnesses(db, &tampered) {
		t.Fatal("certificate accepted a path beginning at an accept instead of its rule root")
	}
}

func TestBlockAOTBudgetFallbackAndLocalRetention(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{
		{ID: 1, Pattern: `[a-z]~[x-z]+`}, {ID: 2, Pattern: `b~y.*tail`},
	})
	for name, options := range map[string]BlockAOTOptions{
		"input": {MaxInputStates: 1}, "bytes": {MaxBytes: 1}, "work": {MaxWork: 1},
		"dfa": {MaxDFAStates: 2},
	} {
		t.Run(name, func(t *testing.T) {
			p, r, err := CompileBlockAOT(context.Background(), db, options)
			if p != nil || err != nil || r.FallbackReason == "" {
				t.Fatalf("budget not abandoned cleanly: plan=%v reason=%q err=%v", p != nil, r.FallbackReason, err)
			}
			scratch, err := AllocateScratch(db)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := db.AnyString("a~x", scratch); !got || err != nil {
				t.Fatalf("exact source fallback: %v %v", got, err)
			}
		})
	}
	for _, options := range []BlockAOTOptions{
		{MaxPathWork: 1}, {MaxPathDepth: 1}, {MaxWitnessPaths: 1},
		{MaxProductStates: 1}, {MaxProofWork: 1}, {MaxWitnessStates: 1},
	} {
		p, _ := blockAOTTestPlan(t, db, options)
		blockAOTCheck(t, db, p, []string{"", "a~x", "b~ytail", "b~", "\na~z\n", "\xff"}, true)
	}
}

type blockAOTCancelContext struct{ calls, after int }

func (c *blockAOTCancelContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *blockAOTCancelContext) Done() <-chan struct{}       { return nil }
func (c *blockAOTCancelContext) Value(any) any               { return nil }
func (c *blockAOTCancelContext) Err() error {
	c.calls++
	if c.calls >= c.after {
		return context.Canceled
	}
	return nil
}

func TestBlockAOTCancellation(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{
		{ID: 1, Pattern: `[a-z]~[x-z]+`}, {ID: 2, Pattern: `b~y.*tail`},
	})
	for _, after := range []int{1, 2, 10, 100, 1000, 3000} {
		ctx := &blockAOTCancelContext{after: after}
		p, _, err := CompileBlockAOT(ctx, db, BlockAOTOptions{})
		if p != nil || !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel after %d: p=%v err=%v calls=%d", after, p != nil, err, ctx.calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, _, err := CompileBlockAOT(ctx, db, BlockAOTOptions{MaxWork: 1})
	if p != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation did not take priority over budget: %v %v", p != nil, err)
	}
}

func TestBlockAOTUnsupportedAndInvalid(t *testing.T) {
	for _, expression := range []Expression{
		{Pattern: `a+`, Flags: FlagSingleMatch}, {Pattern: `a+`, Flags: FlagQuiet},
		{Pattern: `a+`, Flags: FlagUTF8}, {Pattern: `a+`, Flags: FlagUTF8 | FlagUCP},
		{Pattern: `a+`, Flags: FlagPrefilter}, {Pattern: `\Afoo`}, {Pattern: `foo\z`},
		{Pattern: `\bfoo`}, {Pattern: `f\Koo`}, {Pattern: `\h+`},
		{Pattern: `a+`, Extensions: &ExpressionExtensions{HasMinOffset: true, MinOffset: 1}},
	} {
		db := blockAOTTestDatabase(t, []Expression{expression})
		p, r, err := CompileBlockAOT(nil, db, BlockAOTOptions{})
		if p != nil || r.FallbackReason == "" || err != nil {
			t.Fatalf("unsupported %q flags=%v: p=%v reason=%q err=%v", expression.Pattern, expression.Flags, p != nil, r.FallbackReason, err)
		}
	}
	for _, mode := range []Mode{ModeStream, ModeVectored} {
		db, err := Compile([]Expression{{ID: 1, Pattern: `a+`}}, CompileOptions{Mode: mode})
		if err != nil {
			t.Fatal(err)
		}
		p, r, err := CompileBlockAOT(nil, db, BlockAOTOptions{})
		if p != nil || r.FallbackReason == "" || err != nil {
			t.Fatalf("mode %v: %v %q %v", mode, p != nil, r.FallbackReason, err)
		}
	}
	for _, mutate := range []func(*Database){
		func(db *Database) { db.states[db.byteStarts[0]].Out1 = len(db.states) },
		func(db *Database) { db.states[db.byteStarts[0]].Out1 = db.byteStarts[1] },
		func(db *Database) { db.states[db.patterns[0].Accept].Pattern = 1 },
	} {
		db := blockAOTTestDatabase(t, []Expression{{ID: 1, Pattern: `a+`}, {ID: 2, Pattern: `b+`}})
		mutate(db)
		p, _, err := CompileBlockAOT(nil, db, BlockAOTOptions{})
		if p != nil || !errors.Is(err, ErrInvalidDatabase) {
			t.Fatalf("invalid graph not rejected: %v %v", p != nil, err)
		}
	}
	db := blockAOTTestDatabase(t, []Expression{{ID: 1, Pattern: `literal`}})
	db.patterns[0].Accept = 123456 // Fast accept is not an NFA identity.
	p, _ := blockAOTTestPlan(t, db, BlockAOTOptions{})
	if !p.AnyString("literal") {
		t.Fatal("Fast.Accept was incorrectly used")
	}
	db.ac.nodes[0].Next['l'] = 0
	p, _, err := CompileBlockAOT(nil, db, BlockAOTOptions{})
	if p != nil || !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("invalid actual AC not rejected: %v %v", p != nil, err)
	}
}

func TestBlockAOTDeterminismRandomAndZeroAllocs(t *testing.T) {
	db := blockAOTTestDatabase(t, []Expression{
		{ID: 1, Pattern: `(?m)^foo[0-9]+$`}, {ID: 2, Pattern: `a[bc]+d`},
		{ID: 3, Pattern: `\x00\xff`}, {ID: 4, Pattern: `(?i:k+)`},
	})
	p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
	p2, r2 := blockAOTTestPlan(t, db, BlockAOTOptions{})
	if !reflect.DeepEqual(p, p2) || !reflect.DeepEqual(r, r2) {
		t.Fatal("recompile changed the plan or proof report")
	}
	random := rand.New(rand.NewSource(20261231))
	var inputs []string
	for i := 0; i < 3000; i++ {
		input := make([]byte, random.Intn(128))
		_, _ = random.Read(input)
		inputs = append(inputs, string(input))
	}
	for _, length := range []int{0, 8, 15, 16, 17, 24, 31, 32, 33, 63, 64, 65, 512} {
		inputs = append(inputs, strings.Repeat("!", length), strings.Repeat("!", length)+"\nfoo123\n")
	}
	blockAOTCheck(t, db, p, inputs, true)
	input := []byte("a long negative string that has no matching expression")
	s := string(input)
	if got := testing.AllocsPerRun(1000, func() { _ = p.AnyString(s); _ = p.Any(input) }); got != 0 {
		t.Fatalf("kernel allocations=%v", got)
	}
}
