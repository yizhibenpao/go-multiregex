package acregexp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type countingReader struct {
	reader io.Reader
	reads  int
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.reads++
	return r.reader.Read(p)
}

func TestScannerContextCancellationIsStickyUntilReset(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = scanner.ScanBytesContext(ctx, []byte("a"), true, nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled scan error=%v", err)
	}
	if again := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(again, ErrScanCanceled) {
		t.Fatalf("sticky canceled scan error=%v", again)
	}

	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("scan after Reset error=%v", err)
	}
}

func TestScannerContextCancellationBetweenBoundedChunks(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var callbacks int
	err = scanner.ScanBytesContext(ctx, bytes.Repeat([]byte{'a'}, scanContextChunkBytes*2),
		true, func(Match) bool {
			callbacks++
			if callbacks == 1 {
				cancel()
			}
			return true
		})
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-scan cancellation error=%v", err)
	}
	if callbacks == 0 {
		t.Fatal("cancellation fixture did not process the first bounded chunk")
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("mid-scan cancellation was not sticky: %v", err)
	}
	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("scan after mid-scan Reset error=%v", err)
	}
}

func TestScannerContextVectoredAndReaderLifecycle(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "abc"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := scanSerializableProgram(t, program, []byte("xxabc"))

	vectored := program.NewScanner()
	got, err := scanProgramScanner(vectored, []byte("xxabc"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("baseline matches=%v want=%v", got, want)
	}

	contextScanner := program.NewScanner()
	contextMatches := make([]Match, 0, len(want))
	if err := contextScanner.ScanVectoredContext(context.Background(),
		[][]byte{[]byte("xx"), nil, []byte("abc")}, func(match Match) bool {
			contextMatches = append(contextMatches, match)
			return true
		}); err != nil {
		t.Fatal(err)
	}
	if len(contextMatches) != len(want) {
		t.Fatalf("context vectored matches=%v want=%v", contextMatches, want)
	}

	canceledScanner := program.NewScanner()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader := &countingReader{reader: strings.NewReader("abc")}
	err = canceledScanner.ScanReaderContext(ctx, reader,
		func(Match) bool { return true })
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled reader error=%v", err)
	}
	if reader.reads != 0 {
		t.Fatalf("pre-canceled reader was unexpectedly consumed: %d", reader.reads)
	}
}

func FuzzScannerContextMalformed(f *testing.F) {
	f.Add([]byte("abc"))
	f.Add([]byte{0, 0xff, '\n', 'a'})
	f.Add([]byte{})

	program, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		scanner := program.NewScanner()
		if err := scanner.ScanBytesContext(context.Background(), data, true, nil); err != nil &&
			!errors.Is(err, ErrResourceLimit) {
			t.Fatalf("context scan error=%v", err)
		}
		scanner.Reset()
		mid := len(data) / 2
		if err := scanner.ScanVectoredContext(context.Background(),
			[][]byte{data[:mid], data[mid:]}, nil); err != nil &&
			!errors.Is(err, ErrResourceLimit) {
			t.Fatalf("vectored context scan error=%v", err)
		}
	})
}
