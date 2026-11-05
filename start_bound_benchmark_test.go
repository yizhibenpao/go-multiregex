package acregexp

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// This is the full pre-dominance insertion algorithm, retained only as a
// test/benchmark reference. It is never used by a scanner. In particular, it
// does not have the new policy check on the existing-state/track-all path.
func boundLegacyAdd(s *stateSet, state int, start uint64) bool {
	if s.seen[state] != s.stamp {
		if s.trackAll && s.budget != nil && s.budget.count >= s.budget.limit {
			s.budget.exceeded = true
			return false
		}
		s.seen[state] = s.stamp
		s.start[state] = start
		if s.trackAll {
			s.allStarts[state] = append(s.allStarts[state][:0], start)
			s.active++
			s.budget.count++
		}
		s.states = append(s.states, state)
		return true
	}
	if s.trackAll {
		for _, existing := range s.allStarts[state] {
			if existing == start {
				return false
			}
		}
		if s.budget != nil && s.budget.count >= s.budget.limit {
			s.budget.exceeded = true
			return false
		}
		s.allStarts[state] = append(s.allStarts[state], start)
		s.active++
		s.budget.count++
		if start < s.start[state] {
			s.start[state] = start
		}
		return true
	}
	if start < s.start[state] {
		s.start[state] = start
		return true
	}
	return false
}

func checkBoundAddParity(t *testing.T, sequence []byte, trackAll bool, limit uint8) {
	t.Helper()
	a := newStateSetPtr(8, trackAll, &activeStartBudget{limit: 1 + int(limit%32)})
	b := newStateSetPtr(8, trackAll, &activeStartBudget{limit: 1 + int(limit%32)})
	for i, value := range sequence {
		switch value {
		case 0:
			a.reset()
			b.reset()
		case 1:
			a.clear()
			b.clear()
		case 2:
			a.stamp, b.stamp = ^uint32(0), ^uint32(0)
			a.reset()
			b.reset()
		default:
			state, start := int(value%8), uint64(value/8)
			got := a.add(state, start)
			want := boundLegacyAdd(b, state, start)
			if got != want {
				t.Fatalf("operation %d return=%t want=%t", i, got, want)
			}
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("operation %d changed full-start state: got=%+v want=%+v", i, a, b)
		}
	}
}

func TestBoundAddLegacyParity(t *testing.T) {
	sequence := make([]byte, 512)
	for i := range sequence {
		sequence[i] = byte(i * 13)
	}
	for _, all := range []bool{false, true} {
		for _, limit := range []uint8{0, 7, 31} {
			checkBoundAddParity(t, sequence, all, limit)
		}
	}
}

func FuzzBoundAddLegacyParity(f *testing.F) {
	for _, all := range []bool{false, true} {
		f.Add([]byte{8, 16, 24, 8, 0, 16, 1, 32, 2, 40}, all, uint8(7))
		f.Add([]byte{255, 247, 239, 231, 223, 215, 207, 199}, all, uint8(0))
	}
	f.Fuzz(func(t *testing.T, sequence []byte, all bool, limit uint8) {
		if len(sequence) > 256 {
			return
		}
		checkBoundAddParity(t, sequence, all, limit)
	})
}

func boundCostDatabase(policy string) (*Database, error) {
	expression := approximateAlternatingExpression(true)
	expression.Extensions.HasMaxLength, expression.Extensions.MaxLength = true, 2
	expressions := []Expression{expression}
	if policy == "mixed-upper" {
		expressions = append(expressions, Expression{
			ID: 11, Pattern: "x+", Flags: FlagQuiet,
			Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2},
		})
	}
	return Compile(expressions, CompileOptions{})
}

func TestBoundSteadyScan(t *testing.T) {
	for _, policy := range []string{"upper", "mixed-upper"} {
		for _, size := range []int{64, 256} {
			t.Run(fmt.Sprintf("%s/size=%d", policy, size), func(t *testing.T) {
				db, err := boundCostDatabase(policy)
				if err != nil {
					t.Fatal(err)
				}
				scratch, err := db.AllocateScratch()
				if err != nil {
					t.Fatal(err)
				}
				input := []byte(strings.Repeat("ab", size/2))
				scan := func() {
					var count uint64
					err := db.ScanWithScratch(scratch, input, func(match Match) error {
						count++
						want := Match{ID: 7, From: 2*count - 2, To: 2 * count}
						if match != want {
							return fmt.Errorf("match=%v want=%v", match, want)
						}
						return nil
					})
					if err != nil || count != uint64(size/2) {
						t.Fatalf("count=%d want=%d err=%v", count, size/2, err)
					}
				}
				scan()
				clone, err := scratch.Clone()
				if err != nil {
					t.Fatal(err)
				}
				for _, candidate := range []*Scratch{scratch, clone} {
					scratch = candidate
					scan()
					allocs := testing.AllocsPerRun(5, func() {
						if err := db.ScanWithScratch(candidate, input, nil); err != nil {
							panic(err)
						}
					})
					if allocs != 0 {
						t.Fatalf("warmed scan allocations=%v", allocs)
					}
				}
				t.Logf("formula spans=%d; live starts=%d; graph states=%d",
					size/2, scratch.rt.budget.count, len(db.states))
			})
		}
	}
}

func BenchmarkBoundSteadyScan(b *testing.B) {
	for _, policy := range []string{"upper", "mixed-upper"} {
		for _, size := range []int{64, 256} {
			b.Run(fmt.Sprintf("%s/size=%d", policy, size), func(b *testing.B) {
				db, err := boundCostDatabase(policy)
				if err != nil {
					b.Fatal(err)
				}
				scratch, err := db.AllocateScratch()
				if err != nil {
					b.Fatal(err)
				}
				input := []byte(strings.Repeat("ab", size/2))
				if err := db.ScanWithScratch(scratch, input, nil); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := db.ScanWithScratch(scratch, input, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkBoundDuplicateAdd(b *testing.B) {
	benchmarkBoundDuplicateAdd(b, []bool{false, true})
}

func BenchmarkBoundDuplicateAddReverse(b *testing.B) {
	benchmarkBoundDuplicateAdd(b, []bool{true, false})
}

func benchmarkBoundDuplicateAdd(b *testing.B, order []bool) {
	for _, size := range []int{1, 8, 64} {
		for _, last := range []bool{false, true} {
			for _, legacy := range order {
				b.Run(fmt.Sprintf("size=%d/last=%t/legacy=%t", size, last, legacy), func(b *testing.B) {
					set := newStateSetPtr(1, true, &activeStartBudget{limit: 128})
					for i := 0; i < size; i++ {
						set.add(0, uint64(i))
					}
					var start uint64
					if last {
						start = uint64(size - 1)
					}
					add := (*stateSet).add
					if legacy {
						add = boundLegacyAdd
					}
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if add(set, 0, start) {
							b.Fatal("duplicate was inserted")
						}
					}
				})
			}
		}
	}
}
