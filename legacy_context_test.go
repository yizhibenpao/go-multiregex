package acregexp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLegacyContextScanMatchesNonContextScan(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `needle`,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	data := strings.Repeat("x", 32767) + "needle" + strings.Repeat("y", 32768)
	want := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte(data), handler)
	})
	got := collect(t, func(handler MatchHandler) error {
		return db.ScanContext(context.Background(), []byte(data), handler)
	})
	if len(got) != len(want) {
		t.Fatalf("context match count = %d, want %d: got %#v want %#v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("context match %d = %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestLegacyContextVectoredAndScratch(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `a+`,
	}}, CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	chunks := [][]byte{[]byte("xxa"), nil, []byte("aa"), []byte("y")}
	want := collect(t, func(handler MatchHandler) error {
		return db.ScanVectored(chunks, handler)
	})
	got := collect(t, func(handler MatchHandler) error {
		return db.ScanVectoredContext(context.Background(), chunks, handler)
	})
	if len(got) != len(want) {
		t.Fatalf("vectored context match count = %d, want %d: got %#v want %#v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("vectored context match %d = %#v, want %#v", i, got[i], want[i])
		}
	}

	scratch, err := db.AllocateScratch()
	if err != nil {
		t.Fatal(err)
	}
	scratchGot := collect(t, func(handler MatchHandler) error {
		return db.ScanVectoredWithScratchContext(context.Background(), scratch, chunks, handler)
	})
	if len(scratchGot) != len(want) {
		t.Fatalf("scratch context match count = %d, want %d", len(scratchGot), len(want))
	}
	for i := range want {
		if scratchGot[i] != want[i] {
			t.Fatalf("scratch context match %d = %#v, want %#v", i, scratchGot[i], want[i])
		}
	}
}

func TestLegacyContextCancellationIsStable(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `needle`,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = db.ScanContext(ctx, []byte(strings.Repeat("x", legacyScanContextChunkBytes)), nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scan error = %v, want ErrScanCanceled wrapping context.Canceled", err)
	}

	scratch, err := db.AllocateScratch()
	if err != nil {
		t.Fatal(err)
	}
	err = db.ScanWithScratchContext(ctx, scratch, []byte("x"), nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scratch scan error = %v, want ErrScanCanceled wrapping context.Canceled", err)
	}
	if err := db.ScanWithScratch(scratch, []byte("needle"), nil); err != nil {
		t.Fatalf("scratch reuse after cancellation: %v", err)
	}
}

type deterministicCancelContext struct {
	calls       int
	cancelAfter int
}

func (c *deterministicCancelContext) Deadline() (deadline time.Time, ok bool) {
	return time.Time{}, false
}

func (c *deterministicCancelContext) Done() <-chan struct{} {
	return nil
}

func (c *deterministicCancelContext) Err() error {
	c.calls++
	if c.calls > c.cancelAfter {
		return context.Canceled
	}
	return nil
}

func (c *deterministicCancelContext) Value(key any) any {
	return nil
}

func TestLegacyContextChecksBetweenLargeChunks(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `needle`,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	ctx := &deterministicCancelContext{cancelAfter: 3}
	err = db.ScanContext(ctx, []byte(strings.Repeat("x", legacyScanContextChunkBytes*4)), nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("large scan error = %v, want cancellation between chunks", err)
	}
	if ctx.calls <= ctx.cancelAfter {
		t.Fatalf("context checks = %d, want more than %d", ctx.calls, ctx.cancelAfter)
	}
}
