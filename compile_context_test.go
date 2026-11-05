package acregexp

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stepCancelContext struct {
	done  chan struct{}
	once  sync.Once
	calls atomic.Int32
	after int32
}

func newStepCancelContext(after int32) *stepCancelContext {
	return &stepCancelContext{done: make(chan struct{}), after: after}
}

func (c *stepCancelContext) Deadline() (time.Time, bool) {
	return time.Time{}, false
}

func (c *stepCancelContext) Done() <-chan struct{} {
	return c.done
}

func (c *stepCancelContext) Err() error {
	if c.calls.Add(1) > c.after {
		c.once.Do(func() { close(c.done) })
		return context.Canceled
	}
	return nil
}

func (c *stepCancelContext) Value(any) any {
	return nil
}

func TestCompileContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := CompileContext(ctx, []Expression{{ID: 7, Pattern: "abc"}}, CompileOptions{})
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("CompileContext cancellation = %v", err)
	}

	deadlineCtx, deadlineCancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer deadlineCancel()
	_, err = CompileContext(deadlineCtx, []Expression{{ID: 8, Pattern: "abc"}}, CompileOptions{})
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CompileContext deadline = %v", err)
	}
}

func TestCompileContextCancelsDuringNFAConstruction(t *testing.T) {
	ctx := newStepCancelContext(12)
	_, err := CompileContext(ctx, []Expression{{
		ID:      1,
		Pattern: "(?:ab|cd|ef){1000}",
	}}, CompileOptions{MaxStates: 10000})
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-compile cancellation = %v", err)
	}
}

func TestPreparePatternContextCancellationBetweenRewritePhases(t *testing.T) {
	ctx := newStepCancelContext(1)
	_, _, _, err := preparePatternContext(ctx, `(?x)(?:a|b)`, FlagAllowEmpty)
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("rewrite-phase cancellation = %v", err)
	}
	if ctx.calls.Load() < 2 {
		t.Fatalf("rewrite-phase cancellation checks = %d, want at least 2", ctx.calls.Load())
	}
}

func TestCompileSetContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := CompileSetContext(ctx, []Rule{{ID: 1, Expr: "abc"}}, Options{})
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("CompileSetContext cancellation = %v", err)
	}
}

func TestCompileSetMalformedCorpusNeverPanics(t *testing.T) {
	patterns := []string{
		`[`,
		`(?P<`,
		`(?=a)b`,
		`(?>a)`,
		`(?P=name)`,
		`(*UTF8)\C`,
		`(?:ab|cd){100000000}`,
	}
	for _, pattern := range patterns {
		pattern := pattern
		t.Run(pattern, func(t *testing.T) {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("CompileSet panicked for %q: %v", pattern, recovered)
				}
			}()
			if _, err := CompileSet([]Rule{{ID: 1, Expr: pattern}}, Options{}); err == nil {
				t.Fatalf("CompileSet accepted malformed or unsupported pattern %q", pattern)
			}
		})
	}
}

func TestExecutionPlanContextCancellation(t *testing.T) {
	rules := make([]Rule, 512)
	analyses := make([]RuleAnalysis, len(rules))
	for i := range rules {
		rules[i] = Rule{ID: uint32(i + 1), Expr: "abc"}
	}
	ctx := newStepCancelContext(8)
	_, err := buildExecutionPlanContext(ctx, rules, analyses, Options{})
	if !errors.Is(err, ErrCompileCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("execution plan cancellation = %v", err)
	}
}

func TestCompileContextCompatibilityWrappers(t *testing.T) {
	if _, err := CompileContext(nil, []Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{}); err != nil {
		t.Fatalf("nil context compile: %v", err)
	}
	if _, err := CompileMultiContext(context.Background(), []string{"abc"}, []uint32{1}, []Flags{0}, CompileOptions{}); err != nil {
		t.Fatalf("multi context compile: %v", err)
	}
	if _, err := CompileLiteralMultiContext(context.Background(), [][]byte{[]byte("abc")}, []uint32{1}, []Flags{0}, CompileOptions{}); err != nil {
		t.Fatalf("literal context compile: %v", err)
	}
}
