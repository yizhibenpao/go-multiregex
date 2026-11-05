package acregexp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type captureStepContext struct {
	context.Context
	allow int
	calls int
}

func (c *captureStepContext) Err() error {
	c.calls++
	if c.calls > c.allow {
		return context.Canceled
	}
	return nil
}

func TestCaptureScannerContextCancellationStickyUntilReset(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewCaptureScanner()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = scanner.ScanBytesContext(ctx, []byte("a"), true, nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled capture scan error=%v", err)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("capture cancellation was not sticky: %v", err)
	}

	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("capture scan after Reset error=%v", err)
	}
}

func TestCaptureScannerContextCancellationBetweenBoundedChunks(t *testing.T) {
	const size = scanContextChunkBytes * 2
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a+)`}}, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxCaptureInputBytes: size},
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewCaptureScanner()
	ctx := &captureStepContext{Context: context.Background(), allow: 2}
	err = scanner.ScanBytesContext(ctx, bytes.Repeat([]byte{'a'}, size), true, nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("bounded append cancellation error=%v", err)
	}
	if scanner.BufferedBytes() != scanContextChunkBytes {
		t.Fatalf("partial buffered bytes=%d want=%d", scanner.BufferedBytes(), scanContextChunkBytes)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("bounded append cancellation was not sticky: %v", err)
	}
	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("capture scan after bounded Reset error=%v", err)
	}
}

func TestCaptureContextVectoredReaderAndConfirmation(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a+)`}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("aa")
	want := captureResults(t, p, data)

	scanner := p.NewCaptureScanner()
	var got []CaptureMatch
	if err := scanner.ScanVectoredContext(context.Background(),
		[][]byte{[]byte("a"), nil, []byte("a")},
		func(match CaptureMatch) bool {
			got = append(got, match)
			return true
		}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, []byte("aa")) || !reflectCaptureMatches(got, want) {
		t.Fatalf("context vectored captures=%v want=%v", got, want)
	}

	scanner.Reset()
	reader := &countingReader{reader: strings.NewReader("aa")}
	got = nil
	if err := scanner.ScanReaderContext(context.Background(), reader,
		func(match CaptureMatch) bool {
			got = append(got, match)
			return true
		}); err != nil {
		t.Fatal(err)
	}
	if reader.reads == 0 || !reflectCaptureMatches(got, want) {
		t.Fatalf("context reader reads=%d captures=%v want=%v", reader.reads, got, want)
	}

	canceledReader := p.NewCaptureScanner()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader = &countingReader{reader: strings.NewReader("aa")}
	if err := canceledReader.ScanReaderContext(ctx, reader, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("pre-canceled capture reader error=%v", err)
	}
	if reader.reads != 0 {
		t.Fatalf("pre-canceled capture reader reads=%d", reader.reads)
	}

	confirmationCtx := &captureStepContext{Context: context.Background(), allow: 6}
	if err := p.ScanCapturesContext(confirmationCtx, bytes.Repeat([]byte{'a'}, 128),
		func(CaptureMatch) bool { return true }); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("capture confirmation cancellation error=%v", err)
	}
}

func TestDatabaseCaptureContextLifecycle(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `(?P<x>a+)`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := db.ScanCapturesContext(ctx, []byte("aa"), nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("database pre-canceled capture error=%v", err)
	}

	scanner, err := db.NewCaptureScannerWithOptions(DatabaseCaptureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := scanner.ScanVectoredContext(ctx, [][]byte{[]byte("a"), []byte("a")}, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("database capture scanner cancellation error=%v", err)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("database capture scanner cancellation was not sticky: %v", err)
	}
	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("database capture scanner after Reset error=%v", err)
	}
}

func FuzzCaptureScannerContextMalformed(f *testing.F) {
	f.Add([]byte("aa"))
	f.Add([]byte{0, 0xff, '\n', 'a'})
	f.Add([]byte{})

	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a+)`}}, Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		scanner := p.NewCaptureScanner()
		if err := scanner.ScanBytesContext(context.Background(), data, true, nil); err != nil &&
			!errors.Is(err, ErrResourceLimit) {
			t.Fatalf("capture context scan error=%v", err)
		}
		scanner.Reset()
		mid := len(data) / 2
		if err := scanner.ScanVectoredContext(context.Background(),
			[][]byte{data[:mid], data[mid:]}, nil); err != nil &&
			!errors.Is(err, ErrResourceLimit) {
			t.Fatalf("capture context vectored error=%v", err)
		}
	})
}

func (c *captureStepContext) Deadline() (time.Time, bool) {
	return time.Time{}, false
}

func reflectCaptureMatches(got, want []CaptureMatch) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index].RuleID != want[index].RuleID ||
			got[index].Start != want[index].Start ||
			got[index].End != want[index].End ||
			len(got[index].Captures) != len(want[index].Captures) {
			return false
		}
		for capture := range got[index].Captures {
			if got[index].Captures[capture] != want[index].Captures[capture] {
				return false
			}
		}
	}
	return true
}
