package acregexp

import "testing"

func TestBlockGateEligibilityCachedAtCompileAndRebuiltAfterUnmarshal(t *testing.T) {
	eligible, err := Compile([]Expression{
		{ID: 1, Pattern: `foo.*bar`},
		{ID: 2, Pattern: `(?:foo)?bar`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if !eligible.blockGateEligibilityReady {
		t.Fatal("Compile did not initialize block-gate eligibility")
	}
	if !eligible.blockGateEligible {
		t.Fatal("eligible database was cached as ineligible")
	}

	encoded, err := eligible.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Compile([]Expression{{
		ID:      9,
		Pattern: `stale`,
		Extensions: &ExpressionExtensions{
			HasMinOffset: true,
			MinOffset:    7,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.blockGateEligibilityReady || loaded.blockGateEligible {
		t.Fatal("replacement database did not start with the expected ineligible cache")
	}
	if err := loaded.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	if !loaded.blockGateEligibilityReady {
		t.Fatal("UnmarshalBinary did not rebuild block-gate eligibility")
	}
	if !loaded.blockGateEligible {
		t.Fatal("eligible database became ineligible after UnmarshalBinary")
	}
	if loaded.blockGate == nil {
		t.Fatal("UnmarshalBinary did not rebuild the block gate")
	}
}

func TestBlockGateEligibilityIneligibleFallbackAndExecutionPaths(t *testing.T) {
	ineligible, err := Compile([]Expression{
		{ID: 1, Pattern: `needle`, Extensions: &ExpressionExtensions{HasMinOffset: true, MinOffset: 7}},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if !ineligible.blockGateEligibilityReady {
		t.Fatal("Compile did not initialize ineligible block-gate eligibility")
	}
	if ineligible.blockGateEligible {
		t.Fatal("ineligible database was cached as eligible")
	}
	if ineligible.blockGate != nil {
		t.Fatal("ineligible database unexpectedly received a block gate")
	}
	scratch, err := AllocateScratch(ineligible)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ineligible.AnyString("needle", scratch); err != nil || got {
		t.Fatalf("ineligible AnyString=(%t,%v), want exact fallback miss", got, err)
	}
	if scratch.blockGateScratch.fallbacks == 0 {
		t.Fatal("ineligible Any did not use exact fallback")
	}

	eligible, err := Compile([]Expression{{ID: 1, Pattern: `foo.*bar`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err = AllocateScratch(eligible)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := eligible.AnyString("foo bar", scratch); err != nil || !got {
		t.Fatalf("eligible AnyString=(%t,%v), want gate/verifier match", got, err)
	}
	if scratch.blockGateScratch.gate != eligible.blockGate {
		t.Fatal("eligible Any did not use the compiled block gate")
	}
	if scratch.blockVerifier.db != eligible {
		t.Fatal("eligible Any did not use the block verifier")
	}
}

func TestBlockGateEligibilitySafeFallbackForUninitializedDatabase(t *testing.T) {
	compiled, err := Compile([]Expression{{ID: 1, Pattern: `foo.*bar`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	uninitialized := *compiled
	uninitialized.blockGateEligibilityReady = false
	uninitialized.blockGateEligible = false
	if !blockGateDatabaseEligible(&uninitialized) {
		t.Fatal("uninitialized database did not use the safe eligibility fallback")
	}
}
