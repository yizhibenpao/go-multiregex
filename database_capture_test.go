package acregexp

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestDatabaseScanCapturesAllEndpointsAcrossModes(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `(?P<head>a+)`},
		{ID: 2, Pattern: `(?P<digit>\d)`},
	}
	data := []byte("aa1")
	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		t.Run(modeName(mode), func(t *testing.T) {
			db, err := Compile(expressions, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, err := collectDatabaseCompleteMatches(db, data)
			if err != nil {
				t.Fatal(err)
			}
			var got []CaptureMatch
			if err := db.ScanCaptures(data, func(match CaptureMatch) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("capture result count=%d want=%d: %v", len(got), len(want), got)
			}
			for index, match := range got {
				if match.ID != want[index].ID || match.From != want[index].From ||
					match.To != want[index].To || match.RuleID != match.ID ||
					match.Start != int64(match.From) || match.End != int64(match.To) {
					t.Fatalf("capture match %d=%v want ordinary=%v", index, match, want[index])
				}
				if len(match.Captures) == 0 || match.Captures[0].Start != int64(match.From) ||
					match.Captures[0].End != int64(match.To) {
					t.Fatalf("whole capture %d=%v", index, match.Captures)
				}
			}
			if len(got) < 3 {
				t.Fatalf("all-endpoint fixture did not produce multiple endpoints: %v", got)
			}
		})
	}
}

func TestDatabaseScanCapturesUTF8LiteralCloneAndSerializedBoundary(t *testing.T) {
	utf8DB, err := Compile([]Expression{{
		ID: 1, Pattern: `(?P<word>é+)`, Flags: FlagUTF8,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	var utf8Matches []CaptureMatch
	if err := utf8DB.ScanCaptures([]byte("ééx"), func(match CaptureMatch) bool {
		utf8Matches = append(utf8Matches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(utf8Matches) != 2 ||
		utf8Matches[0].Captures[1].Start != 0 || utf8Matches[0].Captures[1].End != 2 ||
		utf8Matches[1].Captures[1].Start != 0 || utf8Matches[1].Captures[1].End != 4 {
		t.Fatalf("UTF-8 captures=%v", utf8Matches)
	}

	literalDB, err := CompileLiteral([]byte("ab"), 2, 0, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	var literalMatches []CaptureMatch
	if err := literalDB.ScanCaptures([]byte("zab"), func(match CaptureMatch) bool {
		literalMatches = append(literalMatches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(literalMatches) != 1 || !reflect.DeepEqual(literalMatches[0].Captures,
		[]Capture{{Name: "", Start: 1, End: 3}}) {
		t.Fatalf("literal captures=%v", literalMatches)
	}

	clone, err := utf8DB.Clone()
	if err != nil {
		t.Fatal(err)
	}
	var cloneMatches []CaptureMatch
	if err := clone.ScanCaptures([]byte("ééx"), func(match CaptureMatch) bool {
		cloneMatches = append(cloneMatches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cloneMatches, utf8Matches) {
		t.Fatalf("clone captures=%v want=%v", cloneMatches, utf8Matches)
	}

	wire, err := utf8DB.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.ScanCaptures([]byte("ééx"), func(CaptureMatch) bool { return true }); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("serialized capture metadata error=%v", err)
	}
}

func TestDatabaseScanCapturesUnsupportedAndLifecycle(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `(?P<x>a)`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ScanCapturesWithOptions([]byte("a"), DatabaseCaptureOptions{MaxCaptureBytes: -1},
		func(CaptureMatch) bool { return true }); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("negative capture budget error=%v", err)
	}
	if err := db.ScanCaptures([]byte("a"), func(CaptureMatch) bool { return false }); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback termination error=%v", err)
	}

	resetDB, err := Compile([]Expression{{ID: 1, Pattern: `a\Kb`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := resetDB.ScanCaptures([]byte("ab"), func(CaptureMatch) bool { return true }); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("reset capture error=%v", err)
	}

	approximateDB, err := Compile([]Expression{{
		ID: 1, Pattern: "a", Flags: FlagAllowEmpty,
		Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: 1},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := approximateDB.ScanCaptures([]byte("a"), func(CaptureMatch) bool { return true }); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("approximate capture error=%v", err)
	}

	mixedDB, err := Compile([]Expression{
		{ID: 1, Pattern: `(?P<x>a)`},
		{ID: 2, Pattern: "z"},
		{ID: 3, Pattern: "1&2", Flags: FlagCombination},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	var mixed []CaptureMatch
	if err := mixedDB.ScanCaptures([]byte("a"), func(match CaptureMatch) bool {
		mixed = append(mixed, match)
		return true
	}); err != nil {
		t.Fatalf("unmatched unsupported rule blocked ordinary capture scan: %v", err)
	}
	if len(mixed) != 1 || mixed[0].ID != 1 {
		t.Fatalf("mixed database ordinary captures=%v", mixed)
	}
	if err := mixedDB.ScanCaptures([]byte("az"), func(CaptureMatch) bool { return true }); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("matched combination capture error=%v", err)
	}
}

func TestDatabaseScanCapturesConcurrentIsolation(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `(?P<word>a+)`},
		{ID: 2, Pattern: `(?P<digit>\d)`},
	}
	data := []byte("aa1aa2")
	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		t.Run(modeName(mode), func(t *testing.T) {
			db, err := Compile(expressions, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			var want []CaptureMatch
			if err := db.ScanCaptures(data, func(match CaptureMatch) bool {
				want = append(want, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			const workers = 16
			var wg sync.WaitGroup
			errs := make(chan error, workers)
			for worker := 0; worker < workers; worker++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var got []CaptureMatch
					err := db.ScanCaptures(data, func(match CaptureMatch) bool {
						got = append(got, match)
						return true
					})
					if err == nil && !reflect.DeepEqual(got, want) {
						err = errors.New("concurrent capture result differs from reference")
					}
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestDatabaseCaptureScannerChunksReaderAndLimits(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `(?P<word>a+)`},
		{ID: 2, Pattern: `(?P<digit>\d)`},
	}
	data := []byte("aa1")
	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		t.Run(modeName(mode), func(t *testing.T) {
			db, err := Compile(expressions, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, err := collectDatabaseCaptures(db, data)
			if err != nil {
				t.Fatal(err)
			}
			scanner := db.NewCaptureScanner()
			if scanner == nil {
				t.Fatal("Database.NewCaptureScanner returned nil")
			}
			var got []CaptureMatch
			for offset := range data {
				if err := scanner.ScanBytes(data[offset:offset+1], offset+1 == len(data),
					func(match CaptureMatch) bool {
						got = append(got, match)
						return true
					}); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("database chunk captures=%v want=%v", got, want)
			}
			if scanner.BufferedBytes() != len(data) {
				t.Fatalf("database buffered bytes=%d want=%d", scanner.BufferedBytes(), len(data))
			}
			if err := scanner.ScanBytes(nil, true, nil); !errors.Is(err, ErrClosedStream) {
				t.Fatalf("closed database capture scanner error=%v", err)
			}
			scanner.Reset()
			got = nil
			if err := scanner.ScanReader(strings.NewReader(string(data)), func(match CaptureMatch) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("database reader captures=%v want=%v", got, want)
			}
		})
	}

	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	limited, err := db.NewCaptureScannerWithOptions(DatabaseCaptureOptions{
		MaxCaptureInputBytes: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := limited.ScanBytes([]byte("aa"), false, nil); err != nil {
		t.Fatal(err)
	}
	if err := limited.ScanBytes([]byte("1"), false, nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("database capture input limit error=%v", err)
	}
	if !errors.Is(limited.ScanBytes(nil, true, nil), ErrResourceLimit) {
		t.Fatal("database capture input limit was not sticky")
	}
	limited.Reset()
	if err := limited.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NewCaptureScannerWithOptions(DatabaseCaptureOptions{
		MaxCaptureInputBytes: -1,
	}); !errors.Is(err, ErrInvalidDatabase) {
		t.Fatalf("negative database capture input limit error=%v", err)
	}
	if (*Database)(nil).NewCaptureScanner() != nil {
		t.Fatal("nil Database returned a capture scanner")
	}
}

func FuzzDatabaseCaptureMalformedLifecycle(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("a+"),
		[]byte(`(?P<x>a+)`),
		[]byte(`a\Kb`),
		[]byte(`[a-`),
		[]byte(`(?=a)`),
		[]byte{0xff, 0x00, 0x01, 'a'},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 {
			raw = []byte("a")
		}
		if len(raw) > 256 {
			raw = raw[:256]
		}
		patternEnd := min(len(raw), 64)
		pattern := string(raw[:patternEnd])
		data := append([]byte(nil), raw...)
		if len(data) > 128 {
			data = data[:128]
		}
		flags := Flags(0)
		if raw[0]&1 != 0 {
			flags |= FlagUTF8
		}
		if raw[0]&2 != 0 {
			flags |= FlagLiteral
		}
		if raw[0]&4 != 0 {
			flags |= FlagAllowEmpty
		}
		expressions := []Expression{{ID: 1, Pattern: pattern, Flags: flags}}
		if raw[0]&8 != 0 {
			expressions = []Expression{
				{ID: 1, Pattern: "a"},
				{ID: 2, Pattern: "1&1", Flags: FlagCombination},
			}
		}
		if raw[0]&16 != 0 && expressions[0].Flags&FlagCombination == 0 {
			expressions[0].Extensions = &ExpressionExtensions{
				HasEditDistance: true,
				EditDistance:    1,
			}
			expressions[0].Flags &^= FlagUTF8 | FlagLiteral
		}
		for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
			db, err := Compile(expressions, CompileOptions{
				Mode:            mode,
				MaxStates:       512,
				MaxACNodes:      512,
				MaxActiveStarts: 64,
			})
			if err != nil {
				continue
			}
			_ = db.ScanCaptures(data, nil)
			_ = db.ScanCaptures(data, func(CaptureMatch) bool { return true })
			_ = db.ScanCaptures(data, func(CaptureMatch) bool { return false })
			if clone, cloneErr := db.Clone(); cloneErr == nil {
				_ = clone.ScanCaptures(data, func(CaptureMatch) bool { return true })
			}
			if scanner := db.NewCaptureScanner(); scanner != nil {
				_ = scanner.ScanBytes(data, true, func(CaptureMatch) bool { return true })
				scanner.Reset()
				_ = scanner.ScanReader(strings.NewReader(string(data)),
					func(CaptureMatch) bool { return true })
			}
			if wire, marshalErr := db.MarshalBinary(); marshalErr == nil {
				if restored, restoreErr := Deserialize(wire); restoreErr == nil {
					_ = restored.ScanCaptures(data, nil)
					_ = restored.ScanCaptures(data, func(CaptureMatch) bool { return true })
				}
			}
		}
	})
}

func collectDatabaseCaptures(db *Database, data []byte) ([]CaptureMatch, error) {
	var captures []CaptureMatch
	err := db.ScanCaptures(data, func(match CaptureMatch) bool {
		captures = append(captures, match)
		return true
	})
	return captures, err
}

func collectDatabaseCompleteMatches(db *Database, data []byte) ([]Match, error) {
	var matches []Match
	handler := func(match Match) error {
		matches = append(matches, match)
		return nil
	}
	switch db.mode {
	case ModeBlock:
		return matches, db.Scan(data, handler)
	case ModeStream:
		stream, err := db.OpenStream()
		if err != nil {
			return nil, err
		}
		if err := stream.Scan(data, handler); err != nil {
			return nil, err
		}
		return matches, stream.Close(handler)
	case ModeVectored:
		return matches, db.ScanVectored([][]byte{data}, handler)
	default:
		return nil, ErrInvalidMode
	}
}

func modeName(mode Mode) string {
	switch mode {
	case ModeBlock:
		return "block"
	case ModeStream:
		return "stream"
	case ModeVectored:
		return "vectored"
	default:
		return "invalid"
	}
}
