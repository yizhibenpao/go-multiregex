package acregexp

import (
	"reflect"
	"strings"
	"testing"
)

// Match the earlier legacy controls' flags, expressions and inputs. In
// particular, mixed-unbounded does not qualify for global start expiration.
func windowControls() []struct {
	name        string
	expressions []Expression
	input       []byte
} {
	lower := approximateAlternatingExpression(true)
	lower.Extensions.HasMinLength, lower.Extensions.MinLength = true, 4
	mixed := []Expression{approximateAlternatingExpression(true), {
		ID: 11, Pattern: "x+", Flags: FlagQuiet,
		Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2},
	}}
	return []struct {
		name        string
		expressions []Expression
		input       []byte
	}{
		{"ordinary", []Expression{{Pattern: "foo[ab]r"}}, []byte(strings.Repeat("xxfoobbrbar--", 8))},
		{"lower", []Expression{lower}, []byte(strings.Repeat("ab", 32))},
		{"mixed-unbounded", mixed, []byte(strings.Repeat("ab", 32))},
	}
}

func TestWindowControlWarm(t *testing.T) {
	for _, test := range windowControls() {
		for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
			db, err := Compile(test.expressions, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			var want []Match
			if test.name != "ordinary" {
				end := uint64(2)
				if test.name == "lower" {
					end = 4
				}
				for ; end <= uint64(len(test.input)); end += 2 {
					want = append(want, Match{ID: 7, To: end})
				}
			}
			got := collect(t, func(h MatchHandler) error {
				switch mode {
				case ModeBlock:
					return db.Scan(test.input, h)
				case ModeVectored:
					return db.ScanVectored([][]byte{test.input[:7], nil, test.input[7:]}, h)
				default:
					stream, err := db.OpenStream()
					if err != nil {
						return err
					}
					for _, value := range test.input {
						if err := stream.Scan([]byte{value}, h); err != nil {
							return err
						}
					}
					return stream.Close(h)
				}
			})
			reference := collect(t, func(h MatchHandler) error {
				return fullStartWindowReference(db).scan(test.input, h, true)
			})
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(got, reference) {
				t.Fatalf("%s mode=%v got=%v want=%v fullStart=%v", test.name, mode, got, want, reference)
			}
			if mode != ModeBlock {
				continue
			}
			scratch, err := db.AllocateScratch()
			if err != nil {
				t.Fatal(err)
			}
			clone, err := scratch.Clone()
			if err != nil {
				t.Fatal(err)
			}
			for _, scratch := range []*Scratch{scratch, clone} {
				got := collect(t, func(h MatchHandler) error {
					return db.ScanWithScratch(scratch, test.input, h)
				})
				if !reflect.DeepEqual(got, want) {
					t.Fatal("scratch/clone changed complete control vectors")
				}
				allocs := testing.AllocsPerRun(5, func() {
					if err := db.ScanWithScratch(scratch, test.input, nil); err != nil {
						panic(err)
					}
				})
				if allocs != 0 {
					t.Fatalf("%s warmed allocations=%v", test.name, allocs)
				}
			}
			if test.name == "ordinary" {
				got := collect(t, func(h MatchHandler) error {
					return db.ScanWithScratch(scratch, []byte("foobrfooar"), h)
				})
				if want := []Match{{To: 5}, {From: 5, To: 10}}; !reflect.DeepEqual(got, want) {
					t.Fatalf("ordinary positive control got=%v want=%v", got, want)
				}
			}
			t.Logf("%s input=%d completeSpans=%d liveStarts=%d warmedAllocs=0",
				test.name, len(test.input), len(want), scratch.rt.budget.count)
		}
	}
}

func BenchmarkWindowControlWarm(b *testing.B) {
	for _, test := range windowControls() {
		b.Run(test.name, func(b *testing.B) {
			db, err := Compile(test.expressions, CompileOptions{})
			if err != nil {
				b.Fatal(err)
			}
			scratch, err := db.AllocateScratch()
			if err != nil {
				b.Fatal(err)
			}
			if err := db.ScanWithScratch(scratch, test.input, nil); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(test.input)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := db.ScanWithScratch(scratch, test.input, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
