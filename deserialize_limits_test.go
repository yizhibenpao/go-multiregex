package acregexp

import (
	"errors"
	"testing"
)

func TestDeserializeOptionsBoundUntrustedPayload(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "alpha"},
		{ID: 2, Pattern: `a.+a`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		options DeserializeOptions
	}{
		{name: "bytes", options: DeserializeOptions{MaxBytes: len(wire) - 1}},
		{name: "states", options: DeserializeOptions{MaxStates: 1}},
		{name: "patterns", options: DeserializeOptions{MaxPatterns: 1}},
		{name: "ac nodes", options: DeserializeOptions{MaxACNodes: 1}},
		{name: "literal bytes", options: DeserializeOptions{MaxLiteralBytes: 2}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := DeserializeWithOptions(wire, test.options); !errors.Is(err, ErrInvalidDatabase) {
				t.Fatalf("options=%+v error=%v", test.options, err)
			}
		})
	}

	if _, err := DeserializeWithOptions(wire, DeserializeOptions{}); err != nil {
		t.Fatalf("default options rejected valid database: %v", err)
	}
	if err := ValidateDatabaseWithOptions(wire, DeserializeOptions{MaxPatterns: 1}); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("ValidateDatabaseWithOptions error = %v", err)
	}
	if _, err := SerializedDatabaseInfoWithOptions(wire, DeserializeOptions{MaxBytes: len(wire) - 1}); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("SerializedDatabaseInfoWithOptions error = %v", err)
	}
	if _, err := SerializedDatabaseSizeWithOptions(wire, DeserializeOptions{MaxStates: 1}); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("SerializedDatabaseSizeWithOptions error = %v", err)
	}
}

func TestDeserializeOptionsValidation(t *testing.T) {
	tests := []DeserializeOptions{
		{MaxBytes: -1},
		{MaxStates: -1},
		{MaxPatterns: -1},
		{MaxACNodes: -1},
		{MaxCombinationNodes: -1},
		{MaxCombinationDepth: -1},
		{MaxLiteralBytes: -1},
		{MaxBytes: maxSerializedBytes + 1},
		{MaxStates: maxSerializedStates + 1},
		{MaxPatterns: maxSerializedPatterns + 1},
		{MaxACNodes: maxSerializedNodes + 1},
		{MaxCombinationNodes: maxCombinationNodes + 1},
		{MaxCombinationDepth: maxCombinationDepth + 1},
		{MaxLiteralBytes: maxSerializedBytes + 1},
	}
	for _, options := range tests {
		if _, err := DeserializeWithOptions(nil, options); !errors.Is(err, ErrInvalidDeserializeOptions) {
			t.Fatalf("options=%+v error=%v", options, err)
		}
	}
}

func TestDatabaseUnmarshalBinaryWithOptionsPreservesReceiverOnFailure(t *testing.T) {
	source, err := Compile([]Expression{{ID: 1, Pattern: "alpha"}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := source.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	target, err := Deserialize(wire)
	if err != nil {
		t.Fatal(err)
	}
	before := target.Info()
	if err := target.UnmarshalBinaryWithOptions(wire, DeserializeOptions{MaxPatterns: 0}); err != nil {
		t.Fatalf("default-limited reload failed: %v", err)
	}
	if target.Info() != before {
		t.Fatalf("successful default-limited reload changed metadata: before=%+v after=%+v",
			before, target.Info())
	}
	if err := target.UnmarshalBinaryWithOptions(wire, DeserializeOptions{MaxBytes: len(wire) - 1}); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("bounded reload error = %v", err)
	}
	if target.Info() != before {
		t.Fatalf("failed bounded reload mutated receiver: before=%+v after=%+v",
			before, target.Info())
	}
}
