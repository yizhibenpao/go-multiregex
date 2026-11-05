package acregexp

import (
	"bytes"
	"errors"
	"testing"
)

func TestProgramRuntimeBudgetPendingOutputAndReset(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: "a"}}
	base, err := CompileSet(rules, Options{
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxBufferedBytes: 1 << 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseBytes := base.NewScanner().RuntimeStats().Bytes
	limit := baseBytes + 2*overlapPendingMatchBytes
	program, err := CompileSet(rules, Options{
		MatchMode: FindAllOverlapping,
		Limits: Limits{
			MaxBufferedBytes: 1 << 10,
			MaxRuntimeBytes:  limit,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}
	if got := scanner.RuntimeStats().Bytes; got != baseBytes {
		t.Fatalf("initial runtime bytes=%d want=%d", got, baseBytes)
	}
	err = scanner.ScanBytes([]byte("aaa"), false, nil)
	if !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("scan error=%v, want ErrResourceLimit", err)
	}
	stats := scanner.RuntimeStats()
	if !stats.BudgetExceeded || stats.BudgetResource != "pending" {
		t.Fatalf("unexpected runtime budget snapshot: %+v", stats)
	}
	if stats.Bytes > limit {
		t.Fatalf("runtime bytes exceeded limit after rejected append: %+v", stats)
	}
	scanner.Reset()
	if stats := scanner.RuntimeStats(); stats.BudgetExceeded || stats.Bytes > limit {
		t.Fatalf("Reset did not clear runtime budget state: %+v", stats)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("scan after Reset failed: %v", err)
	}
}

func TestProgramRuntimeBudgetOrderedInputAdmission(t *testing.T) {
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxBufferedBytes: 512},
	}
	base, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, options)
	if err != nil {
		t.Fatal(err)
	}
	baseBytes := base.NewScanner().RuntimeStats().Bytes
	options.Limits.MaxRuntimeBytes = baseBytes + 64
	program, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, options)
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	err = scanner.ScanBytes(bytes.Repeat([]byte("x"), 1024), false, nil)
	if !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("scan error=%v, want ErrResourceLimit", err)
	}
	stats := scanner.RuntimeStats()
	if stats.BudgetResource != "input" || !stats.BudgetExceeded {
		t.Fatalf("unexpected ordered budget snapshot: %+v", stats)
	}
	if stats.Bytes > options.Limits.MaxRuntimeBytes {
		t.Fatalf("ordered runtime bytes exceeded limit: %+v", stats)
	}
}

func TestCaptureScannerRuntimeBudgetInput(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a+)`}}, Options{
		Limits: Limits{
			MaxCaptureInputBytes: 64,
			MaxRuntimeBytes:      64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewCaptureScanner()
	if scanner == nil {
		t.Fatal("NewCaptureScanner returned nil")
	}
	err = scanner.ScanBytes(bytes.Repeat([]byte("a"), 65), true, nil)
	if !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("capture scan error=%v, want ErrResourceLimit", err)
	}
	if scanner.BufferedBytes() != 0 {
		t.Fatalf("input was retained after rejected budget reservation: %d", scanner.BufferedBytes())
	}
}

func FuzzProgramRuntimeBudgetLifecycle(f *testing.F) {
	f.Add([]byte("a.*z|a"), uint8(0), uint8(0))
	f.Add([]byte{0, 0xff, 'a', 'z'}, uint8(1), uint8(7))
	f.Add([]byte(""), uint8(2), uint8(31))
	f.Fuzz(func(t *testing.T, data []byte, mode uint8, control uint8) {
		if len(data) > 512 {
			data = data[:512]
		}
		expr := string(data)
		if expr == "" {
			expr = "a"
		}
		matchMode := MatchMode(mode % 3)
		limit := int64(control%8) * 64
		program, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{
			MatchMode: matchMode,
			EnableDFA: control&1 != 0,
			Limits: Limits{
				MaxRuntimeBytes:  limit,
				MaxBufferedBytes: 256,
				MaxReplayBytes:   1 << 16,
				MaxDFAStates:     8,
				MaxDFABytes:      1 << 16,
			},
		})
		if err != nil {
			return
		}
		scanner := program.NewScanner()
		if scanner == nil {
			t.Fatal("NewScanner returned nil")
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("runtime budget scan panicked: %v", recovered)
			}
		}()
		for at := 0; at < len(data); {
			next := at + 1 + int(control%17)
			if next > len(data) {
				next = len(data)
			}
			if err := scanner.ScanBytes(data[at:next], next == len(data), nil); err != nil {
				if !errors.Is(err, ErrResourceLimit) &&
					!errors.Is(err, ErrScanTerminated) &&
					!errors.Is(err, ErrClosedStream) {
					t.Fatalf("unexpected scan error: %v", err)
				}
				return
			}
			at = next
		}
		if len(data) == 0 {
			_ = scanner.ScanBytes(nil, true, nil)
		}
	})
}
