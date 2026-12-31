package acregexp

import (
	"os"
	"testing"
)

func TestStateSetResetReleasesActiveStarts(t *testing.T) {
	for _, trackAll := range []bool{false, true} {
		name := "trackAll=false"
		if trackAll {
			name = "trackAll=true"
		}
		t.Run(name, func(t *testing.T) {
			budget := &activeStartBudget{limit: 8}
			set := newStateSet(2, trackAll, budget)
			if !set.add(0, 10) || !set.add(1, 30) {
				t.Fatal("initial state additions failed")
			}
			if trackAll && !set.add(0, 20) {
				t.Fatal("additional start was not tracked")
			}

			wantCount := 0
			if trackAll {
				wantCount = 3
			}
			if budget.count != wantCount {
				t.Fatalf("budget count before reset=%d, want %d", budget.count, wantCount)
			}

			set.reset()
			if len(set.states) != 0 || set.active != 0 {
				t.Fatalf("state set not empty after reset: states=%v active=%d", set.states, set.active)
			}
			if budget.count != 0 {
				t.Fatalf("budget count after reset=%d, want 0", budget.count)
			}

			if !set.add(0, 40) {
				t.Fatal("state could not be added after reset")
			}
			if trackAll {
				if !set.add(0, 50) {
					t.Fatal("new start could not be tracked after reset")
				}
				if got := set.allStarts[0]; len(got) != 2 || got[0] != 40 || got[1] != 50 {
					t.Fatalf("stale starts remained after reset: got %v, want [40 50]", got)
				}
				if budget.count != 2 || set.active != 2 {
					t.Fatalf("budget after new starts: count=%d active=%d, want 2", budget.count, set.active)
				}
			} else {
				if set.start[0] != 40 {
					t.Fatalf("start after reset=%d, want 40", set.start[0])
				}
				if budget.count != 0 || set.active != 0 {
					t.Fatalf("non-trackAll set changed active budget: count=%d active=%d", budget.count, set.active)
				}
			}
		})
	}
}

func TestStateSetResetStampOverflowClearsSeen(t *testing.T) {
	budget := &activeStartBudget{limit: 4}
	set := newStateSet(2, true, budget)
	set.stamp = ^uint32(0) - 1
	set.reset()
	if set.stamp != ^uint32(0) {
		t.Fatalf("stamp before overflow reset=%d, want %d", set.stamp, ^uint32(0))
	}
	if !set.add(0, 10) || !set.add(1, 20) {
		t.Fatal("state additions at max stamp failed")
	}
	set.reset()

	if set.stamp != 1 {
		t.Fatalf("stamp after overflow reset=%d, want 1", set.stamp)
	}
	for i, stamp := range set.seen {
		if stamp != 0 {
			t.Fatalf("seen[%d]=%d after overflow reset, want 0", i, stamp)
		}
	}
	if len(set.states) != 0 || set.active != 0 || budget.count != 0 {
		t.Fatalf("active state remained after overflow reset: states=%v active=%d budget=%d",
			set.states, set.active, budget.count)
	}

	if !set.add(0, 30) || !set.add(1, 40) {
		t.Fatal("state additions failed after overflow reset")
	}
	if got := set.allStarts[0]; len(got) != 1 || got[0] != 30 {
		t.Fatalf("stale starts remained for state 0: got %v, want [30]", got)
	}
	if got := set.allStarts[1]; len(got) != 1 || got[0] != 40 {
		t.Fatalf("stale starts remained for state 1: got %v, want [40]", got)
	}
	if budget.count != 2 || set.active != 2 {
		t.Fatalf("budget after re-adding states: count=%d active=%d, want 2", budget.count, set.active)
	}
}

func TestRuntimeStateResetRestoresBudgetLimit(t *testing.T) {
	budget := &activeStartBudget{limit: 2}
	rt := &runtimeState{
		budget:  budget,
		raw:     newStateSetPtr(1, true, budget),
		nextRaw: newStateSetPtr(1, true, budget),
		closure: newStateSetPtr(1, true, budget),
	}
	if !rt.raw.add(0, 10) || !rt.raw.add(0, 20) {
		t.Fatal("initial starts did not reach the active-start limit")
	}
	if rt.raw.add(0, 30) || !budget.exceeded {
		t.Fatal("initial active-start limit was not enforced")
	}

	rt.reset()
	if budget.count != 0 || rt.raw.active != 0 || budget.exceeded {
		t.Fatalf("reset did not release budget: count=%d active=%d exceeded=%t",
			budget.count, rt.raw.active, budget.exceeded)
	}
	if !rt.raw.add(0, 40) || !rt.raw.add(0, 50) {
		t.Fatal("reset did not restore the active-start budget")
	}
	if rt.raw.add(0, 60) || !budget.exceeded || budget.count != 2 {
		t.Fatalf("active-start limit after reset: count=%d exceeded=%t",
			budget.count, budget.exceeded)
	}
}

func TestRuntimeStateResetResetsAllStateSets(t *testing.T) {
	budget := &activeStartBudget{limit: 8, exceeded: true}
	rt := &runtimeState{
		budget:  budget,
		raw:     newStateSetPtr(2, true, budget),
		nextRaw: newStateSetPtr(2, true, budget),
		closure: newStateSetPtr(2, true, budget),
	}
	if !rt.raw.add(0, 10) || !rt.nextRaw.add(1, 20) || !rt.closure.add(0, 30) {
		t.Fatal("initial state additions failed")
	}

	rt.reset()

	for name, set := range map[string]*stateSet{
		"raw":     rt.raw,
		"nextRaw": rt.nextRaw,
		"closure": rt.closure,
	} {
		if len(set.states) != 0 || set.active != 0 || set.stamp != 2 {
			t.Errorf("%s after runtime reset: states=%v active=%d stamp=%d",
				name, set.states, set.active, set.stamp)
		}
	}
	if budget.count != 0 || budget.exceeded {
		t.Fatalf("budget after runtime reset: count=%d exceeded=%t, want 0 and false",
			budget.count, budget.exceeded)
	}
}

func BenchmarkPerexRuntimeStateSetReset(b *testing.B) {
	encoded, err := os.ReadFile("../generatedb/perex.db")
	if err != nil {
		b.Skipf("local perex.db is unavailable: %v", err)
	}
	db, err := Deserialize(encoded)
	if err != nil {
		b.Fatal(err)
	}

	for _, test := range []struct {
		name  string
		reset bool
	}{
		{name: "clear"},
		{name: "generation-reset", reset: true},
	} {
		b.Run(test.name, func(b *testing.B) {
			budget := &activeStartBudget{limit: db.maxActiveStarts}
			sets := [3]*stateSet{
				newStateSetPtr(len(db.states), db.trackAllStarts, budget),
				newStateSetPtr(len(db.states), db.trackAllStarts, budget),
				newStateSetPtr(len(db.states), db.trackAllStarts, budget),
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, set := range sets {
					if test.reset {
						set.reset()
					} else {
						set.clear()
					}
				}
			}
		})
	}
}
