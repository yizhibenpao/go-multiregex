package acregexp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func sidecarFixture(t testing.TB) (*Database, *BlockAOTPlan, []byte) {
	t.Helper()
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `^ab+$`, Flags: FlagMultiline | FlagSOMLeftmost},
		{ID: 2, Pattern: `[0-9]\.[0-9]+`},
		{ID: 3, Pattern: "x509", Flags: FlagLiteral},
		{ID: 4, Pattern: `\x00\xff`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	plan, report, err := CompileBlockAOT(nil, db, BlockAOTOptions{})
	if err != nil || plan == nil {
		t.Fatalf("compile AOT: %v %s", err, report.FallbackReason)
	}
	data, err := plan.MarshalBinary(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, plan, data
}

func sidecarReseal(data []byte) {
	checksum := blockAOTChecksum(data)
	copy(data[blockAOTChecksumOffset:], checksum[:])
}

func sidecarBind(t testing.TB, data []byte, db *Database) []byte {
	t.Helper()
	source, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	bound := append([]byte(nil), data...)
	digest := sha256.Sum256(source)
	copy(bound[56:88], digest[:])
	sidecarReseal(bound)
	return bound
}

func TestBlockAOTSidecarRoundTrip(t *testing.T) {
	source, plan, data := sidecarFixture(t)
	before, _ := source.MarshalBinary()
	loaded, err := source.WithBlockAOT(data)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == source || source.blockAOT != nil || loaded.blockAOT == nil {
		t.Fatal("attachment must return a new database and leave the source unchanged")
	}
	if loaded.BlockAOTBackend() != "generic" || source.BlockAOTBackend() != "" ||
		(*Database)(nil).BlockAOTBackend() != "" {
		t.Fatal("backend identity does not describe the selected Any implementation")
	}
	after, _ := source.MarshalBinary()
	cloneData, _ := loaded.MarshalBinary()
	if !bytes.Equal(before, after) || !bytes.Equal(before, cloneData) {
		t.Fatal("attachment changed v8 semantics or serialization")
	}
	if &source.states[0] == &loaded.states[0] || &source.patterns[0] == &loaded.patterns[0] ||
		source.ac == loaded.ac || source.blockGate == loaded.blockGate {
		t.Fatal("attachment must clone the source's mutable storage")
	}
	again, err := plan.MarshalBinary(source)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatalf("sidecar serialization is not deterministic: %v", err)
	}
	table := *plan
	table.source, table.sourcePattern, table.sourcePatterns = nil, nil, 0
	if !reflect.DeepEqual(&table, loaded.blockAOT.plan) {
		t.Fatal("table changed during roundtrip")
	}
	// The caller owns both the serialized bytes and the compiler result.
	// Neither can mutate the attached table.
	clear(data)
	plan.next[0] = plan.hit
	scratch, _ := AllocateScratch(loaded)
	originalScratch, _ := AllocateScratch(source)
	inputs := []string{
		"", "ab", "abb\n", "ab\r\n", "\nab\n", "xxab", "1.2", "1x2", "7.a",
		"123456", "1234567", "x509", "X509", "noise", "\x00\xff", "\xff\x80",
	}
	rng := rand.New(rand.NewSource(20261231))
	alphabet := []byte("ab19.x509\r\n\x00\xff")
	for i := 0; i < 500; i++ {
		input := make([]byte, rng.Intn(80))
		for j := range input {
			input[j] = alphabet[rng.Intn(len(alphabet))]
		}
		inputs = append(inputs, string(input))
	}
	for _, input := range inputs {
		want, wantErr := source.AnyString(input, originalScratch)
		got, gotErr := loaded.AnyString(input, scratch)
		if got != want || gotErr != wantErr {
			t.Fatalf("AnyString(%q)=(%v,%v), source=(%v,%v)", input, got, gotErr, want, wantErr)
		}
		got, gotErr = loaded.Any([]byte(input), scratch)
		if got != want || gotErr != wantErr {
			t.Fatalf("Any(%q)=(%v,%v), source=(%v,%v)", input, got, gotErr, want, wantErr)
		}
	}
	if scratch.blockVerifier.db != nil || scratch.blockGateScratch.gate != nil || scratch.rt.pos != 0 {
		t.Fatal("attached Any entered AC, candidate, or runtime verification instead of AOT")
	}
}

func TestBlockAOTSidecarRejectsCorruption(t *testing.T) {
	db, plan, valid := sidecarFixture(t)
	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{"magic", func(b []byte) { b[0] ^= 1 }},
		{"version", func(b []byte) { binary.LittleEndian.PutUint16(b[8:], 2) }},
		{"header_length", func(b []byte) { binary.LittleEndian.PutUint16(b[10:], 1) }},
		{"target", func(b []byte) { copy(b[12:20], "amd64\x00\x00\x00") }},
		{"byte_order", func(b []byte) { b[20] = 2 }},
		{"index_width", func(b []byte) { b[21] = 32 }},
		{"semantic_version", func(b []byte) { binary.LittleEndian.PutUint16(b[22:], 7) }},
		{"reserved", func(b []byte) { b[26] = 1 }},
		{"zero_classes", func(b []byte) { binary.LittleEndian.PutUint16(b[24:], 0) }},
		{"too_many_classes", func(b []byte) { binary.LittleEndian.PutUint16(b[24:], 257) }},
		{"zero_states", func(b []byte) { binary.LittleEndian.PutUint32(b[28:], 0) }},
		{"too_many_states", func(b []byte) { binary.LittleEndian.PutUint32(b[28:], 65537) }},
		{"overflow_states", func(b []byte) { binary.LittleEndian.PutUint32(b[28:], ^uint32(0)) }},
		{"class_length", func(b []byte) { binary.LittleEndian.PutUint32(b[36:], 255) }},
		{"transition_length", func(b []byte) { binary.LittleEndian.PutUint32(b[40:], ^uint32(0)) }},
		{"EOF_length", func(b []byte) { binary.LittleEndian.PutUint32(b[44:], ^uint32(0)) }},
		{"total_length", func(b []byte) { binary.LittleEndian.PutUint64(b[48:], ^uint64(0)) }},
		{"digest", func(b []byte) { b[56] ^= 1 }},
		{"class_index", func(b []byte) { b[blockAOTHeaderBytes] = byte(plan.classCount) }},
		{"transition_index", func(b []byte) {
			binary.LittleEndian.PutUint16(b[blockAOTHeaderBytes+256:], uint16(len(plan.eof)))
		}},
		{"start", func(b []byte) { binary.LittleEndian.PutUint16(b[32:], uint16(len(plan.eof))) }},
		{"HIT", func(b []byte) { binary.LittleEndian.PutUint16(b[34:], uint16(len(plan.eof))) }},
		{"EOF_value", func(b []byte) { b[len(b)-1] = 2 }},
		{"HIT_EOF", func(b []byte) {
			b[blockAOTHeaderBytes+256+len(plan.next)*2+int(plan.hit)] = 0
		}},
		{"HIT_loop", func(b []byte) {
			q := uint16(0)
			if q == plan.hit {
				q++
			}
			offset := blockAOTHeaderBytes + 256 + int(plan.hit)*plan.classCount*2
			binary.LittleEndian.PutUint16(b[offset:], q)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), valid...)
			tc.mutate(data)
			// Reseal corrupt structures so bounds checks are exercised
			// independently from integrity checking.
			sidecarReseal(data)
			if loaded, err := db.WithBlockAOT(data); loaded != nil || !errors.Is(err, ErrInvalidBlockAOTPlan) {
				t.Fatalf("invalid sidecar accepted: loaded=%v err=%v", loaded != nil, err)
			}
		})
	}
	t.Run("checksum", func(t *testing.T) {
		data := append([]byte(nil), valid...)
		data[blockAOTHeaderBytes] ^= 1
		if _, err := db.WithBlockAOT(data); !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatalf("checksum error=%v", err)
		}
	})
	for _, length := range []int{0, 1, 8, 119, 120, 121, blockAOTHeaderBytes + 255, len(valid) - 1} {
		if _, err := db.WithBlockAOT(valid[:length]); !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatalf("truncated length=%d error=%v", length, err)
		}
	}
	if _, err := db.WithBlockAOT(append(append([]byte(nil), valid...), 0)); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("trailing data error=%v", err)
	}
	other, _ := Compile([]Expression{{ID: 1, Pattern: "different"}}, CompileOptions{})
	if _, err := other.WithBlockAOT(valid); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("different database identity error=%v", err)
	}
}

func TestBlockAOTSidecarScratchAndCallbacks(t *testing.T) {
	source, _, data := sidecarFixture(t)
	loaded, err := source.WithBlockAOT(data)
	if err != nil {
		t.Fatal(err)
	}
	sourceScratch, _ := AllocateScratch(source)
	loadedScratch, _ := AllocateScratch(loaded)
	for _, pair := range []struct {
		db      *Database
		scratch *Scratch
	}{{loaded, sourceScratch}, {source, loadedScratch}} {
		if got, err := pair.db.Any([]byte("x509"), pair.scratch); got || !errors.Is(err, ErrInvalidMode) {
			t.Fatalf("cross-database Any=(%v,%v)", got, err)
		}
		if got, err := pair.db.AnyString("x509", pair.scratch); got || !errors.Is(err, ErrInvalidMode) {
			t.Fatalf("cross-database AnyString=(%v,%v)", got, err)
		}
	}
	broken := &Scratch{db: loaded}
	if got, err := loaded.AnyString("x509", broken); got || !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("invalid scratch skipped Reset: (%v,%v)", got, err)
	}
	input := []byte("ab\nx509 1.2 abb\n")
	var want []Match
	if err := source.Scan(input, func(m Match) error { want = append(want, m); return nil }); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("callback stopped")
	for _, callbackErr := range []error{nil, stop, ErrScanTerminated} {
		if got, err := loaded.Any(input, loadedScratch); !got || err != nil {
			t.Fatalf("Any before Scan=(%v,%v)", got, err)
		}
		var got []Match
		err := loaded.ScanWithScratch(loadedScratch, input, func(m Match) error {
			got = append(got, m)
			return callbackErr
		})
		if err != callbackErr {
			t.Fatalf("callback error changed: got %v, want %v", err, callbackErr)
		}
		expected := want
		if callbackErr != nil {
			expected = want[:1]
		}
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("Scan reports changed: got=%v want=%v", got, expected)
		}
		if got, err := loaded.AnyString("no match", loadedScratch); got || err != nil {
			t.Fatalf("Any after Scan=(%v,%v)", got, err)
		}
	}
	clonedScratch, err := loadedScratch.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := loaded.AnyString("x509", clonedScratch); !got || err != nil {
		t.Fatalf("cloned scratch=(%v,%v)", got, err)
	}
	if got, err := loaded.AnyString("x509", nil); !got || err != nil {
		t.Fatalf("nil scratch=(%v,%v)", got, err)
	}
}

func TestBlockAOTSidecarSourceErrorsAndUnsupported(t *testing.T) {
	_, plan, data := sidecarFixture(t)
	for _, source := range []*Database{nil, {}} {
		for _, sidecar := range [][]byte{nil, data} {
			if _, err := source.WithBlockAOT(sidecar); !errors.Is(err, ErrInvalidDatabase) ||
				errors.Is(err, ErrInvalidBlockAOTPlan) {
				t.Fatalf("invalid source permitted fallback: %v", err)
			}
		}
		if _, err := plan.MarshalBinary(source); !errors.Is(err, ErrInvalidDatabase) {
			t.Fatalf("serialized plan for invalid source: %v", err)
		}
	}
	for _, expression := range []Expression{
		{Pattern: `a+`, Flags: FlagSingleMatch}, {Pattern: `a+`, Flags: FlagQuiet},
		{Pattern: `a+`, Flags: FlagUTF8}, {Pattern: `a+`, Flags: FlagUTF8 | FlagUCP},
		{Pattern: `a+`, Flags: FlagPrefilter}, {Pattern: `\Afoo`}, {Pattern: `foo\z`},
		{Pattern: `\bfoo`}, {Pattern: `f\Koo`}, {Pattern: `\h+`},
		{Pattern: `a+`, Extensions: &ExpressionExtensions{HasMinOffset: true, MinOffset: 1}},
		{Pattern: `a+`, Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}, Flags: FlagAllowEmpty},
		{Pattern: `a+`, Extensions: &ExpressionExtensions{HasHammingDistance: true, HammingDistance: 1}},
	} {
		source, err := Compile([]Expression{expression}, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p, report, err := CompileBlockAOT(nil, source, BlockAOTOptions{})
		if p != nil || err != nil || report.FallbackReason == "" {
			t.Fatalf("P1 must reject %q: %v %v", expression.Pattern, report, err)
		}
		// Even a correctly bound, internally valid table cannot enable
		// semantics that the offline compiler does not support.
		if _, err := source.WithBlockAOT(sidecarBind(t, data, source)); !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatalf("unsupported source %q attached: %v", expression.Pattern, err)
		}
		if _, err := plan.MarshalBinary(source); !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatalf("unsupported source %q serialized: %v", expression.Pattern, err)
		}
	}
	for _, mode := range []Mode{ModeStream, ModeVectored} {
		db, _ := Compile([]Expression{{ID: 1, Pattern: "a+"}}, CompileOptions{Mode: mode})
		if _, err := db.WithBlockAOT(sidecarBind(t, data, db)); !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatalf("mode %d attached: %v", mode, err)
		}
	}
	combination, err := Compile([]Expression{
		{ID: 1, Pattern: "a"}, {ID: 2, Pattern: "1", Flags: FlagCombination},
	}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := combination.WithBlockAOT(sidecarBind(t, data, combination)); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("combination source attached: %v", err)
	}
	corrupt, _ := Compile([]Expression{{ID: 1, Pattern: "a+"}}, CompileOptions{})
	corrupt.states[0].Out1 = len(corrupt.states)
	if _, err := corrupt.WithBlockAOT(nil); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("corrupt semantic database must fail before optional plan: %v", err)
	}
}

func TestBlockAOTSidecarResourceFallbackAndLimitIdentity(t *testing.T) {
	_, _, data := sidecarFixture(t)
	db, err := Compile([]Expression{{
		ID: 1, Pattern: "a+z",
		Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 16},
	}}, CompileOptions{MaxActiveStarts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WithBlockAOT(sidecarBind(t, data, db)); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("resource-sensitive source attached: %v", err)
	}
	for _, optional := range [][]byte{nil, data} {
		fallback := db
		if attached, err := db.WithBlockAOT(optional); err == nil {
			fallback = attached
		} else if !errors.Is(err, ErrInvalidBlockAOTPlan) {
			t.Fatal(err)
		}
		for _, input := range []string{"aaaz", strings.Repeat("a", 32) + "z"} {
			if got, err := fallback.AnyString(input, nil); got || !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("AnyString resource error bypassed: (%v,%v)", got, err)
			}
			if got, err := fallback.Any([]byte(input), nil); got || !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("Any resource error bypassed: (%v,%v)", got, err)
			}
		}
	}
	// A small limit remains usable when this source never charges active
	// start positions, but it is still part of the exact source identity.
	unlimited, _ := Compile([]Expression{{ID: 1, Pattern: "a+"}}, CompileOptions{})
	limited, _ := Compile([]Expression{{ID: 1, Pattern: "a+"}}, CompileOptions{MaxActiveStarts: 1})
	p, _, _ := CompileBlockAOT(nil, unlimited, BlockAOTOptions{})
	encoded, _ := p.MarshalBinary(unlimited)
	if _, err := limited.WithBlockAOT(encoded); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("different MaxActiveStarts accepted: %v", err)
	}
	p, report, err := CompileBlockAOT(nil, limited, BlockAOTOptions{})
	if err != nil || p == nil {
		t.Fatalf("unobservable limit prevented compilation: %v %s", err, report.FallbackReason)
	}
	encoded, _ = p.MarshalBinary(limited)
	attached, err := limited.WithBlockAOT(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := attached.AnyString("aaaa", nil); !got || err != nil {
		t.Fatalf("unobservable limit changed behavior: (%v,%v)", got, err)
	}
}

func TestBlockAOTSidecarInPlaceReloadDiscardsStalePlan(t *testing.T) {
	source, _, data := sidecarFixture(t)
	loaded, err := source.WithBlockAOT(data)
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := Compile([]Expression{
		{ID: 1, Pattern: "different"}, {ID: 2, Pattern: "other"},
		{ID: 3, Pattern: "third"}, {ID: 4, Pattern: "fourth"},
	}, CompileOptions{})
	encoded, _ := replacement.MarshalBinary()
	if err := loaded.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	if loaded.blockAOT.validFor(loaded) {
		t.Fatal("old plan survived database replacement")
	}
	if loaded.BlockAOTBackend() != "" {
		t.Fatal("backend identity retained a stale plan")
	}
	for input, want := range map[string]bool{"x509": false, "different": true} {
		if got, err := loaded.AnyString(input, nil); got != want || err != nil {
			t.Fatalf("reloaded AnyString(%q)=(%v,%v), want %v", input, got, err, want)
		}
	}
}

func TestBlockAOTSidecarSerializationRequiresCompilationSource(t *testing.T) {
	source, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := Compile([]Expression{{ID: 1, Pattern: "b"}}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plan, report, err := CompileBlockAOT(nil, source, BlockAOTOptions{})
	if err != nil || plan == nil {
		t.Fatalf("compile: %v %s", err, report.FallbackReason)
	}
	before, _ := source.MarshalBinary()
	for name, candidate := range map[string]*Database{
		"different semantics": other,
		"same semantics clone": func() *Database {
			clone, err := Deserialize(before)
			if err != nil {
				t.Fatal(err)
			}
			return clone
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if data, err := plan.MarshalBinary(candidate); data != nil || !errors.Is(err, ErrInvalidBlockAOTPlan) {
				t.Fatalf("wrong source produced a sidecar: bytes=%d err=%v", len(data), err)
			}
		})
	}
	if data, err := plan.MarshalBinary(source); err != nil || len(data) == 0 {
		t.Fatalf("exact immutable source rejected: %v", err)
	}
	for name, replacement := range map[string][]byte{
		"same v8 bytes": before,
		"other v8 bytes": func() []byte {
			data, err := other.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			return data
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if err := source.UnmarshalBinary(replacement); err != nil {
				t.Fatal(err)
			}
			if data, err := plan.MarshalBinary(source); data != nil || !errors.Is(err, ErrInvalidBlockAOTPlan) {
				t.Fatalf("in-place reload retained compilation identity: bytes=%d err=%v", len(data), err)
			}
		})
	}
	if _, err := (*BlockAOTPlan)(nil).MarshalBinary(source); !errors.Is(err, ErrInvalidBlockAOTPlan) {
		t.Fatalf("nil plan error=%v", err)
	}
}

func TestBlockAOTSidecarBudgetRefusalFallsBack(t *testing.T) {
	source, _, valid := sidecarFixture(t)
	overBudget := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(overBudget[24:], 256)
	binary.LittleEndian.PutUint32(overBudget[28:], 65536)
	// The dimensional budget must reject this header before any transition
	// allocation, section read, or checksum traversal.
	loaded, err := source.WithBlockAOT(overBudget[:blockAOTHeaderBytes])
	if loaded != nil || !errors.Is(err, ErrInvalidBlockAOTPlan) || !strings.Contains(err.Error(), "plan byte budget") {
		t.Fatalf("oversized dimensions: loaded=%v err=%v", loaded != nil, err)
	}
	fallback := source
	if got, err := fallback.AnyString("x509", nil); !got || err != nil {
		t.Fatalf("validated source fallback changed: (%v,%v)", got, err)
	}
	oversized := make([]byte, MaxBlockAOTSidecarBytes+1)
	if _, err := source.WithBlockAOT(oversized); !errors.Is(err, ErrInvalidBlockAOTPlan) ||
		!strings.Contains(err.Error(), "plan byte budget") {
		t.Fatalf("oversized file error=%v", err)
	}
}

func TestBlockAOTSidecarBoundaryDimensions(t *testing.T) {
	// Each format dimension remains usable within the independent 16 MiB
	// plan budget. Their combined maximum is deliberately rejected above.
	for _, dimensions := range []struct{ classes, states int }{{1, 65536}, {256, 2}} {
		db, plan, _ := sidecarFixture(t)
		// Package-private construction exercises wire limits independently of
		// regex size. Public callers cannot alter these compiler table fields.
		plan.classCount, plan.class = dimensions.classes, [256]uint8{}
		plan.next = make([]uint16, dimensions.classes*dimensions.states)
		plan.eof = make([]bool, dimensions.states)
		plan.start, plan.hit = uint16(dimensions.states-2), uint16(dimensions.states-1)
		for b := range plan.class {
			plan.class[b] = uint8(b % dimensions.classes)
		}
		for class := 0; class < dimensions.classes; class++ {
			plan.next[int(plan.start)*dimensions.classes+class] = plan.hit
			plan.next[int(plan.hit)*dimensions.classes+class] = plan.hit
		}
		plan.eof[plan.hit] = true
		data, err := plan.MarshalBinary(db)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := db.WithBlockAOT(data)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.blockAOT.plan.classCount != dimensions.classes || len(loaded.blockAOT.plan.eof) != dimensions.states {
			t.Fatal("boundary dimensions were truncated")
		}
		if !loaded.blockAOT.plan.Any([]byte{255}) || loaded.blockAOT.plan.Any(nil) {
			t.Fatal("boundary state indexes changed")
		}
	}
}

func TestBlockAOTSidecarAnyZeroAllocations(t *testing.T) {
	source, _, data := sidecarFixture(t)
	loaded, err := source.WithBlockAOT(data)
	if err != nil {
		t.Fatal(err)
	}
	scratch, _ := AllocateScratch(loaded)
	input := []byte("some negative input")
	for _, scan := range []func() (bool, error){
		func() (bool, error) { return loaded.Any(input, scratch) },
		func() (bool, error) { return loaded.AnyString("some negative input", scratch) },
	} {
		allocs := testing.AllocsPerRun(100, func() {
			if matched, err := scan(); matched || err != nil {
				t.Fatalf("negative input: %v %v", matched, err)
			}
		})
		if allocs != 0 {
			t.Fatalf("attached Any allocated %v objects per call", allocs)
		}
	}
}

func TestBlockAOTSidecarPerex(t *testing.T) {
	source := blockAOTPerexDatabase(t)
	plan, report, err := CompileBlockAOT(nil, source, BlockAOTOptions{})
	if err != nil || plan == nil {
		t.Fatalf("perex compile: %v %s", err, report.FallbackReason)
	}
	data, err := plan.MarshalBinary(source)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := source.WithBlockAOT(data)
	if err != nil || loaded.BlockAOTBackend() != "generic" {
		t.Fatalf("perex load: %v", err)
	}
	scratch, _ := AllocateScratch(loaded)
	sourceScratch, _ := AllocateScratch(source)
	inputs := []string{
		"", "8.1", "1x2", "7.a", "123456", "1234567", "libcryptopp.so.",
		".zlib-ng", "x509", "X509", ",.,.1-2", "OpenJDK 64-Bit Server VM (17+35)",
		"\n", "\r\n", "\x00\xff\x80",
	}
	for _, length := range []int{15, 16, 17, 31, 32, 33, 63, 64, 65} {
		negative := strings.Repeat("!", length)
		inputs = append(inputs, negative, negative+"8.1", "x509"+negative, negative+"\n.zlib-ng\n")
	}
	for _, input := range inputs {
		want, wantErr := source.AnyString(input, sourceScratch)
		got, gotErr := loaded.AnyString(input, scratch)
		if got != want || gotErr != wantErr {
			t.Fatalf("perex AnyString(%q)=(%v,%v), source=(%v,%v)", input, got, gotErr, want, wantErr)
		}
		got, gotErr = loaded.Any([]byte(input), scratch)
		if got != want || gotErr != wantErr {
			t.Fatalf("perex Any(%q)=(%v,%v), source=(%v,%v)", input, got, gotErr, want, wantErr)
		}
	}
	t.Logf("perex backend=%s states=%d classes=%d table=%d sidecar=%d bytes cases=%d",
		loaded.BlockAOTBackend(), len(plan.eof), plan.classCount, len(plan.next)*2, len(data), len(inputs))
}
