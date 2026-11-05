package acregexp

import (
	"errors"
	"reflect"
	"testing"
)

func TestStreamSerializationRoundTrip(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc"},
		{ID: 2, Pattern: "a.+b"},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	original, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := original.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := original.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	aliasEncoded, err := original.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(encoded, aliasEncoded) {
		t.Fatal("Serialize and MarshalBinary produced different stream states")
	}

	restored, err := DeserializeStream(db, encoded)
	if err != nil {
		t.Fatal(err)
	}
	target, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Deserialize(encoded); err != nil {
		t.Fatal(err)
	}

	collect := func(stream *Stream) []Match {
		var matches []Match
		if err := stream.Scan([]byte("bc"), func(match Match) error {
			matches = append(matches, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(nil); err != nil {
			t.Fatal(err)
		}
		return matches
	}
	want := []Match{{ID: 1, From: 0, To: 3}}
	if got := collect(original); !reflect.DeepEqual(got, want) {
		t.Fatalf("original stream matches = %#v, want %#v", got, want)
	}
	if got := collect(restored); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored stream matches = %#v, want %#v", got, want)
	}
	if got := collect(target); !reflect.DeepEqual(got, want) {
		t.Fatalf("target stream matches = %#v, want %#v", got, want)
	}
	if _, err := restored.MarshalBinary(); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("MarshalBinary after Close error = %v", err)
	}
}

func TestStreamSerializationACAndDatabaseBinding(t *testing.T) {
	db, err := CompileLiteral([]byte("foobar"), 7, 0, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("foo"), nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := stream.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeStream(db, encoded)
	if err != nil {
		t.Fatal(err)
	}
	var matches []Match
	if err := restored.Scan([]byte("bar"), func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.Close(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(matches, []Match{{ID: 7, From: 0, To: 6}}) {
		t.Fatalf("AC restored matches = %#v", matches)
	}

	other, err := CompileLiteral([]byte("different"), 7, 0, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DeserializeStream(other, encoded); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("wrong database restore error = %v", err)
	}
	if _, err := DeserializeStream(nil, encoded); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("nil database restore error = %v", err)
	}
}

func TestStreamDeserializePreservesReceiverOnFailure(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.UnmarshalBinary([]byte("not a stream")); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("invalid stream state error = %v", err)
	}
	var got []Match
	if err := stream.Scan([]byte("bc"), func(match Match) error {
		got = append(got, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	want := []Match{{ID: 1, From: 0, To: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stream changed after failed UnmarshalBinary: got=%v want=%v", got, want)
	}
}

func TestStreamCompressionAndCopy(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc"},
		{ID: 2, Pattern: "a.+b"},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	source, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	compressed, err := source.Compress()
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := ExpandStream(db, compressed)
	if err != nil {
		t.Fatal(err)
	}
	target, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.ResetAndExpand(compressed); err != nil {
		t.Fatal(err)
	}
	copyTarget, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := copyTarget.ResetAndCopyFrom(source); err != nil {
		t.Fatal(err)
	}

	collect := func(stream *Stream) []Match {
		var matches []Match
		if err := stream.Scan([]byte("bc"), func(match Match) error {
			matches = append(matches, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(nil); err != nil {
			t.Fatal(err)
		}
		return matches
	}
	want := []Match{{ID: 1, From: 0, To: 3}}
	for name, stream := range map[string]*Stream{
		"source":      source,
		"expanded":    expanded,
		"resetExpand": target,
		"resetCopy":   copyTarget,
	} {
		if got := collect(stream); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s matches = %#v, want %#v", name, got, want)
		}
	}

	otherDB, err := Compile([]Expression{{ID: 1, Pattern: "different"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExpandStream(otherDB, compressed); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("compressed state with wrong database error = %v", err)
	}
}

func TestStreamSerializationMixedUTF8AndByteNFA(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "é", Flags: FlagUTF8},
		{ID: 2, Pattern: `[\x80-\xff]{2}`},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if db.byteStarts == nil || len(db.byteStarts) == 0 {
		t.Fatal("mixed database did not build a byte NFA track")
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte{0xc3}, nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := stream.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeStream(db, encoded)
	if err != nil {
		t.Fatal(err)
	}
	var matches []Match
	if err := restored.Scan([]byte{0xa9}, func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.Close(nil); err != nil {
		t.Fatal(err)
	}
	want := []Match{{ID: 2, From: 0, To: 2}, {ID: 1, From: 0, To: 2}}
	if !reflect.DeepEqual(matches, want) {
		t.Fatalf("mixed restored matches = %#v, want %#v", matches, want)
	}
}

func TestStreamSerializationTrackAllState(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      3,
		Pattern: "a+",
		Extensions: &ExpressionExtensions{
			HasMinLength: true,
			MinLength:    2,
		},
	}}, CompileOptions{Mode: ModeStream, MaxActiveStarts: 64})
	if err != nil {
		t.Fatal(err)
	}
	if !db.trackAllStarts {
		t.Fatal("length-constrained database did not enable track-all state")
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := stream.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeStream(db, encoded)
	if err != nil {
		t.Fatal(err)
	}
	var matches []Match
	if err := restored.Scan([]byte("a"), func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.Close(func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(matches, []Match{{ID: 3, From: 0, To: 2}}) {
		t.Fatalf("track-all restored matches = %#v", matches)
	}
}

func TestStreamSerializationRejectsMalformedState(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := stream.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for size := 0; size < len(encoded); size += 3 {
		corrupted := append([]byte(nil), encoded[:size]...)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("DeserializeStream panicked for truncated size %d: %v", size, recovered)
				}
			}()
			restored, decodeErr := DeserializeStream(db, corrupted)
			if decodeErr == nil {
				if scanErr := restored.Scan([]byte("bc"), nil); scanErr != nil {
					t.Fatalf("accepted truncated stream failed scanning: %v", scanErr)
				}
			}
		}()
	}
	for offset := len(streamMagic) + 2 + 32; offset < len(encoded); offset += 5 {
		corrupted := append([]byte(nil), encoded...)
		corrupted[offset] ^= 0x5a
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("DeserializeStream panicked at byte %d: %v", offset, recovered)
				}
			}()
			restored, decodeErr := DeserializeStream(db, corrupted)
			if decodeErr == nil {
				_ = restored.Scan([]byte("bc"), nil)
			}
		}()
	}
}

func TestStreamCompressionRejectsMalformedState(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	compressed, err := stream.Compress()
	if err != nil {
		t.Fatal(err)
	}
	for size := 0; size < len(compressed); size += 3 {
		corrupted := append([]byte(nil), compressed[:size]...)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("ExpandStream panicked for truncated size %d: %v", size, recovered)
				}
			}()
			restored, decodeErr := ExpandStream(db, corrupted)
			if decodeErr == nil {
				_ = restored.Scan([]byte("bc"), nil)
			}
		}()
	}
	for offset := len(compressedStreamMagic) + 2; offset < len(compressed); offset += 5 {
		corrupted := append([]byte(nil), compressed...)
		corrupted[offset] ^= 0x5a
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("ExpandStream panicked at byte %d: %v", offset, recovered)
				}
			}()
			restored, decodeErr := ExpandStream(db, corrupted)
			if decodeErr == nil {
				_ = restored.Scan([]byte("bc"), nil)
			}
		}()
	}
}

func FuzzStreamSerialization(f *testing.F) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc"},
		{ID: 2, Pattern: `a.+b`},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		f.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		f.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		f.Fatal(err)
	}
	seed, err := stream.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("not a stream state"))
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("stream state restore panicked: %v", recovered)
			}
		}()
		restored, err := DeserializeStream(db, data)
		if err != nil {
			return
		}
		_ = restored.Scan([]byte("bc"), nil)
		_ = restored.Close(nil)
	})
}

func FuzzStreamCompression(f *testing.F) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		f.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		f.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		f.Fatal(err)
	}
	seed, err := stream.Compress()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte("not compressed stream state"))
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("compressed stream restore panicked: %v", recovered)
			}
		}()
		restored, err := ExpandStream(db, data)
		if err != nil {
			return
		}
		_ = restored.Scan([]byte("bc"), nil)
		_ = restored.Close(nil)
	})
}
