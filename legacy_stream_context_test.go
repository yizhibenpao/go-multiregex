package acregexp

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLegacyStreamContextMatchesAndLifecycle(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `needle`,
	}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	data := strings.Repeat("x", legacyScanContextChunkBytes-3) +
		"needle" + strings.Repeat("y", legacyScanContextChunkBytes+2) +
		"needle"

	wantStream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	want := collect(t, func(handler MatchHandler) error {
		if err := wantStream.Scan([]byte(data), handler); err != nil {
			return err
		}
		return wantStream.Close(handler)
	})

	gotStream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		if err := gotStream.ScanContext(context.Background(), []byte(data), handler); err != nil {
			return err
		}
		return gotStream.CloseContext(context.Background(), handler)
	})
	if len(got) != len(want) {
		t.Fatalf("stream context match count = %d, want %d: got %#v want %#v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stream context match %d = %#v, want %#v", i, got[i], want[i])
		}
	}
	if err := gotStream.ScanContext(context.Background(), nil, nil); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("scan after context close = %v, want ErrClosedStream", err)
	}
	if err := gotStream.CloseContext(context.Background(), nil); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("close after context close = %v, want ErrClosedStream", err)
	}
	if err := gotStream.Reset(); err != nil {
		t.Fatalf("reset after context close: %v", err)
	}
}

func TestLegacyStreamContextCancellationDoesNotCloseStream(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `needle`,
	}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := stream.ScanContext(ctx, []byte("needle"), nil); !errors.Is(err, ErrScanCanceled) ||
		!errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled stream scan = %v, want ErrScanCanceled wrapping context.Canceled", err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatalf("stream remained unusable after canceled scan: %v", err)
	}

	stream, err = db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("needle"), nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseContext(ctx, nil); !errors.Is(err, ErrScanCanceled) ||
		!errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled stream close = %v, want ErrScanCanceled wrapping context.Canceled", err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatalf("stream close after canceled finalization check: %v", err)
	}
}

func FuzzLegacyStreamContextMalformed(f *testing.F) {
	for _, seed := range []string{
		"abc",
		"(*UTF8)\\p{L}+",
		`a\Z`,
		"(",
		"(?<",
		"\\x{",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, pattern string) {
		if len(pattern) > 256 {
			t.Skip()
		}
		db, err := Compile([]Expression{{
			ID:      1,
			Pattern: pattern,
		}}, CompileOptions{
			Mode:            ModeStream,
			MaxStates:       1024,
			MaxPatternBytes: 256,
			MaxASTDepth:     128,
			MaxASTNodes:     2048,
		})
		if err != nil {
			return
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		input := []byte("prefix\nabc\x00suffix")
		for offset := 0; offset < len(input); {
			end := offset + 3
			if end > len(input) {
				end = len(input)
			}
			if err := stream.ScanContext(context.Background(), input[offset:end], nil); err != nil {
				_ = stream.Reset()
				return
			}
			offset = end
		}
		_, _ = stream.MarshalBinary()

		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := stream.CloseContext(cancelCtx, nil); !errors.Is(err, ErrScanCanceled) ||
			!errors.Is(err, context.Canceled) {
			t.Fatalf("pre-canceled close error = %v", err)
		}
		if err := stream.Reset(); err != nil {
			t.Fatalf("reset after canceled close: %v", err)
		}
		_ = stream.CloseContext(context.Background(), nil)
	})
}
