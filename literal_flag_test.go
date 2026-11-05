package acregexp

import (
	"reflect"
	"testing"
)

func TestFlagLiteralMixedWithRegex(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `a.b`, Flags: FlagLiteral},
		{ID: 2, Pattern: `a.b`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("a.b axb"), handler)
	})
	want := []Match{
		{ID: 2, From: 0, To: 3},
		{ID: 1, From: 0, To: 3},
		{ID: 2, From: 4, To: 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%v want=%v", got, want)
	}
}

func TestFlagLiteralCaseless(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "a.b", Flags: FlagLiteral | FlagCaseless}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("A.B axb"), handler)
	})
	want := []Match{{ID: 1, From: 0, To: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("caseless literal got=%v want=%v", got, want)
	}
}

func TestFlagLiteralByteAndUTF8Semantics(t *testing.T) {
	byteLiteral := string([]byte{0, 0xff, '.'})
	byteDB, err := Compile([]Expression{{ID: 1, Pattern: byteLiteral, Flags: FlagLiteral}},
		CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		stream, err := byteDB.OpenStream()
		if err != nil {
			return err
		}
		if err := stream.Scan([]byte{9, 0}, handler); err != nil {
			return err
		}
		return stream.Scan([]byte{0xff, '.'}, handler)
	})
	want := []Match{{ID: 1, From: 1, To: 4}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("byte literal got=%v want=%v", got, want)
	}

	utf8DB, err := Compile([]Expression{{ID: 2, Pattern: "é.", Flags: FlagLiteral | FlagUTF8}},
		CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	got = collect(t, func(handler MatchHandler) error {
		return utf8DB.ScanVectored([][]byte{[]byte("x\xc3"), []byte{0xa9, '.'}}, handler)
	})
	want = []Match{{ID: 2, From: 1, To: 4}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UTF-8 literal got=%v want=%v", got, want)
	}

	if _, err := Compile([]Expression{{ID: 3, Pattern: string([]byte{0xff}),
		Flags: FlagLiteral | FlagUTF8}}, CompileOptions{}); err == nil {
		t.Fatal("invalid UTF-8 literal was accepted")
	}
}

func TestFlagLiteralAnalysisSerializationAndValidation(t *testing.T) {
	info, err := AnalyzeExpression(Expression{ID: 1, Pattern: `a.b`, Flags: FlagLiteral})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Literal || info.MinWidth != 3 || info.MaxWidth != 3 {
		t.Fatalf("literal analysis=%+v", info)
	}

	db, err := Compile([]Expression{{ID: 1, Pattern: `a.b`, Flags: FlagLiteral}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(wire)
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("a.b"), handler)
	})
	if !reflect.DeepEqual(got, []Match{{ID: 1, From: 0, To: 3}}) {
		t.Fatalf("restored literal got=%v", got)
	}

	if _, err := Compile([]Expression{{ID: 1, Pattern: "1", Flags: FlagLiteral | FlagCombination},
		{ID: 2, Pattern: "x"}}, CompileOptions{}); err == nil {
		t.Fatal("literal combination was accepted")
	}
}
