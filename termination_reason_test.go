package acregexp

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestScanTerminationReasonString(t *testing.T) {
	tests := []struct {
		reason ScanTerminationReason
		want   string
	}{
		{ScanTerminationNone, "none"},
		{ScanTerminationCallback, "callback"},
		{ScanTerminationCanceled, "canceled"},
		{ScanTerminationResourceLimit, "resource_limit"},
		{ScanTerminationReason(255), "none"},
	}
	for _, test := range tests {
		if got := test.reason.String(); got != test.want {
			t.Fatalf("reason %d string=%q want=%q", test.reason, got, test.want)
		}
	}
}

func TestScannerTerminationReasonsAndReset(t *testing.T) {
	t.Run("callback", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		if err := s.ScanBytes([]byte("a"), true, func(Match) bool {
			return false
		}); !errors.Is(err, ErrScanTerminated) {
			t.Fatalf("callback termination error=%v", err)
		}
		if got := s.Stats().TerminationReason; got != ScanTerminationCallback {
			t.Fatalf("callback reason=%v", got)
		}
		s.Reset()
		if got := s.Stats().TerminationReason; got != ScanTerminationNone {
			t.Fatalf("callback reset reason=%v", got)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s := p.NewScanner()
		if err := s.ScanBytesContext(ctx, []byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
			t.Fatalf("cancellation error=%v", err)
		}
		if got := s.Stats().TerminationReason; got != ScanTerminationCanceled {
			t.Fatalf("cancellation reason=%v", got)
		}
		s.Reset()
		if got := s.Stats().TerminationReason; got != ScanTerminationNone {
			t.Fatalf("cancellation reset reason=%v", got)
		}
	})

	t.Run("resource limit", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{
			MatchMode: FindAllNonOverlapping,
			Limits:    Limits{MaxBufferedBytes: 16},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		var scanErr error
		for i := 0; i < 20; i++ {
			scanErr = s.ScanBytes([]byte("a"), false, nil)
			if scanErr != nil {
				break
			}
		}
		if !errors.Is(scanErr, ErrResourceLimit) {
			t.Fatalf("resource error=%v", scanErr)
		}
		if got := s.Stats().TerminationReason; got != ScanTerminationResourceLimit {
			t.Fatalf("resource reason=%v", got)
		}
		s.Reset()
		if got := s.Stats().TerminationReason; got != ScanTerminationNone {
			t.Fatalf("resource reset reason=%v", got)
		}
	})
}

func TestCaptureScannerTerminationReasonsAndReset(t *testing.T) {
	t.Run("callback", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewCaptureScanner()
		if err := s.ScanBytes([]byte("a"), true, func(CaptureMatch) bool {
			return false
		}); !errors.Is(err, ErrScanTerminated) {
			t.Fatalf("callback termination error=%v", err)
		}
		stats := s.Stats()
		if stats.TerminationReason != ScanTerminationCallback {
			t.Fatalf("callback stats=%+v", stats)
		}
		if stats.BufferedBytes != 1 || stats.PeakBufferedBytes != 1 {
			t.Fatalf("callback buffer stats=%+v", stats)
		}
		s.Reset()
		if stats = s.Stats(); stats.TerminationReason != ScanTerminationNone ||
			stats.BufferedBytes != 0 || stats.PeakBufferedBytes != 0 {
			t.Fatalf("callback reset stats=%+v", stats)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s := p.NewCaptureScanner()
		if err := s.ScanBytesContext(ctx, []byte("a"), true, nil); !errors.Is(err, ErrScanCanceled) {
			t.Fatalf("cancellation error=%v", err)
		}
		if got := s.Stats().TerminationReason; got != ScanTerminationCanceled {
			t.Fatalf("cancellation reason=%v", got)
		}
		s.Reset()
		if got := s.Stats().TerminationReason; got != ScanTerminationNone {
			t.Fatalf("cancellation reset reason=%v", got)
		}
	})

	t.Run("resource limit", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a+)`}}, Options{
			Limits: Limits{MaxCaptureInputBytes: 64},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewCaptureScanner()
		err = s.ScanBytes(bytes.Repeat([]byte("a"), 65), true, nil)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("resource error=%v", err)
		}
		if got := s.Stats().TerminationReason; got != ScanTerminationResourceLimit {
			t.Fatalf("resource reason=%v", got)
		}
	})
}

func TestOutputCallbackBudget(t *testing.T) {
	t.Run("scanner", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{
			MatchMode: FindAllNonOverlapping,
			Limits:    Limits{MaxOutputMatches: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		calls := 0
		err = s.ScanBytes([]byte("aa"), true, func(Match) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("scanner output budget error=%v calls=%d", err, calls)
		}
		stats := s.Stats()
		if stats.TerminationReason != ScanTerminationResourceLimit || stats.EmittedMatches != 1 {
			t.Fatalf("scanner output budget stats=%+v", stats)
		}
		if sticky := s.ScanBytes(nil, true, nil); sticky != err {
			t.Fatalf("scanner output budget not sticky: %v != %v", sticky, err)
		}
		s.Reset()
		if stats = s.Stats(); stats.TerminationReason != ScanTerminationNone ||
			stats.EmittedMatches != 0 {
			t.Fatalf("scanner output budget reset stats=%+v", stats)
		}
		if err := s.ScanBytes([]byte("a"), true, nil); err != nil {
			t.Fatalf("scanner output budget reset scan=%v", err)
		}
		if stats = s.Stats(); stats.EmittedMatches != 0 {
			t.Fatalf("nil callback counted as output: %+v", stats)
		}
	})

	t.Run("ordered scanner", func(t *testing.T) {
		p, err := CompileSet([]Rule{
			{ID: 1, Expr: `a.*z|a`},
			{ID: 2, Expr: `b`},
		}, Options{
			MatchMode: FindAllNonOverlapping,
			Limits:    Limits{MaxOutputMatches: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		calls := 0
		err = s.ScanBytes([]byte("azb"), true, func(Match) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("ordered output budget error=%v calls=%d", err, calls)
		}
		if stats := s.Stats(); stats.TerminationReason != ScanTerminationResourceLimit ||
			stats.EmittedMatches != 1 {
			t.Fatalf("ordered output budget stats=%+v", stats)
		}
	})

	t.Run("capture scanner", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
			MatchMode: FindAllNonOverlapping,
			Limits:    Limits{MaxOutputMatches: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewCaptureScanner()
		calls := 0
		err = s.ScanBytes([]byte("aa"), true, func(CaptureMatch) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("capture output budget error=%v calls=%d", err, calls)
		}
		stats := s.Stats()
		if stats.TerminationReason != ScanTerminationResourceLimit || stats.EmittedMatches != 1 {
			t.Fatalf("capture output budget stats=%+v", stats)
		}
		s.Reset()
		if stats = s.Stats(); stats.TerminationReason != ScanTerminationNone ||
			stats.EmittedMatches != 0 {
			t.Fatalf("capture output budget reset stats=%+v", stats)
		}
	})

	t.Run("program capture call", func(t *testing.T) {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
			MatchMode: FindAllNonOverlapping,
			Limits:    Limits{MaxOutputMatches: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = p.ScanCaptures([]byte("aa"), func(CaptureMatch) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("program capture output budget error=%v calls=%d", err, calls)
		}
	})

	t.Run("legacy capture call", func(t *testing.T) {
		db, err := Compile([]Expression{{ID: 1, Pattern: `(?P<x>a+)`}},
			CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatal(err)
		}
		options := DatabaseCaptureOptions{MaxOutputMatches: 1}
		calls := 0
		err = db.ScanCapturesWithOptions([]byte("aa"), options, func(CaptureMatch) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("legacy capture output budget error=%v calls=%d", err, calls)
		}
		scanner, err := db.NewCaptureScannerWithOptions(options)
		if err != nil {
			t.Fatal(err)
		}
		calls = 0
		err = scanner.ScanBytes([]byte("aa"), true, func(CaptureMatch) bool {
			calls++
			return true
		})
		if !errors.Is(err, ErrResourceLimit) || calls != 1 {
			t.Fatalf("legacy capture scanner output budget error=%v calls=%d", err, calls)
		}
	})

	if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{
		Limits: Limits{MaxOutputMatches: -1},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("negative MaxOutputMatches accepted: %v", err)
	}
}

func FuzzTerminationReasonMalformed(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte("a"))
	f.Add([]byte{0xff, 0x00, 0xfe})
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		s := p.NewScanner()
		_ = s.ScanBytes(data, true, nil)
		_ = s.Stats().TerminationReason
		cs := p.NewCaptureScanner()
		_ = cs.ScanBytes(data, true, nil)
		_ = cs.Stats().TerminationReason
	})
}
