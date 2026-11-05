package acregexp

import (
	"context"
	"errors"
	"fmt"
	"io"
)

const defaultMaxCaptureInputBytes = 64 << 20

type captureScanBackend func([]byte, func(CaptureMatch) bool) error
type captureScanBudgetBackend func([]byte, func(CaptureMatch) bool, *runtimeBudget) error
type captureScanContextBackend func(context.Context, []byte, func(CaptureMatch) bool) error
type captureScanBudgetContextBackend func(context.Context, []byte, func(CaptureMatch) bool, *runtimeBudget) error

// CaptureScanner is the bounded, complete-input streaming facade for an
// explicit capture API. It copies non-final chunks and emits captures only
// after the final chunk has been supplied, because a later suffix can change
// the winning rule or capture path.
//
// CaptureScanner is intentionally separate from Scanner: ordinary scanning
// remains allocation-free with respect to capture tags, while this opt-in
// slow path retains the complete input up to MaxCaptureInputBytes. It owns
// mutable state and is not safe for concurrent use; create one per caller.
// Capture callbacks run synchronously and their duration is not included in
// scanner resource statistics.
type CaptureScanner struct {
	scan              captureScanBackend
	scanBudget        captureScanBudgetBackend
	scanContext       captureScanContextBackend
	scanBudgetContext captureScanBudgetContextBackend
	budget            *runtimeBudget
	data              []byte
	peak              int
	limit             int64
	outputLimit       int64
	emittedMatches    uint64
	closed            bool
	terminated        bool
	err               error
}

// CaptureScannerStats is a read-only snapshot of retained capture input and
// the scanner's sticky termination state.
type CaptureScannerStats struct {
	BufferedBytes     int
	PeakBufferedBytes int
	EmittedMatches    uint64
	TerminationReason ScanTerminationReason
}

// NewCaptureScanner returns an independent bounded capture scanner.
// It returns nil for a nil or invalid Program.
func (p *Program) NewCaptureScanner() *CaptureScanner {
	if p == nil || p.db == nil {
		return nil
	}
	limit := p.options.Limits.MaxCaptureInputBytes
	if limit == 0 {
		limit = defaultMaxCaptureInputBytes
	}
	scanner := newCaptureScannerWithBudget(p.ScanCaptures, p.scanCapturesWithBudget, limit,
		newRuntimeBudget(p.options.Limits.MaxRuntimeBytes))
	scanner.outputLimit = p.options.Limits.MaxOutputMatches
	scanner.scanContext = p.ScanCapturesContext
	scanner.scanBudgetContext = p.scanCapturesWithBudgetContext
	return scanner
}

func newCaptureScanner(scan captureScanBackend, limit int64) *CaptureScanner {
	if scan == nil || limit <= 0 {
		return nil
	}
	return &CaptureScanner{
		scan:  scan,
		limit: limit,
		data:  make([]byte, 0, minCaptureInputCapacity(limit)),
	}
}

func newCaptureScannerWithBudget(
	scan captureScanBackend,
	scanBudget captureScanBudgetBackend,
	limit int64,
	budget *runtimeBudget,
) *CaptureScanner {
	scanner := newCaptureScanner(scan, limit)
	if scanner == nil {
		return nil
	}
	scanner.scanBudget = scanBudget
	scanner.budget = budget
	if budget != nil {
		_ = budget.replace(runtimeCaptureInput, int64(cap(scanner.data)))
	}
	return scanner
}

func minCaptureInputCapacity(limit int64) int {
	const initial = 4 << 10
	if limit < initial {
		return int(limit)
	}
	return initial
}

// ScanBytes appends one input chunk. Captures are emitted only when final is
// true. A resource or confirmation error is sticky until Reset.
func (s *CaptureScanner) ScanBytes(data []byte, final bool, emit func(CaptureMatch) bool) error {
	return s.scanBytes(data, final, emit, s.scanInput)
}

func (s *CaptureScanner) scanInput(data []byte, emit func(CaptureMatch) bool) error {
	if s.scanBudget != nil {
		return s.scanBudget(data, emit, s.budget)
	}
	return s.scan(data, emit)
}

func (s *CaptureScanner) scanInputContext(
	ctx context.Context,
	data []byte,
	emit func(CaptureMatch) bool,
) error {
	if err := scanContextError(ctx); err != nil {
		return err
	}
	if s.scanBudgetContext != nil {
		return s.scanBudgetContext(ctx, data, emit, s.budget)
	}
	if s.scanContext != nil {
		return s.scanContext(ctx, data, emit)
	}
	return s.scanInput(data, emit)
}

func (s *CaptureScanner) scanBytes(
	data []byte,
	final bool,
	emit func(CaptureMatch) bool,
	run captureScanBackend,
) error {
	if s == nil || s.scan == nil {
		return ErrInvalidCaptureScanner
	}
	if s.err != nil {
		return s.err
	}
	if s.terminated {
		return ErrScanTerminated
	}
	if s.closed {
		return ErrClosedStream
	}
	if int64(len(data)) > s.limit-int64(len(s.data)) {
		s.err = fmt.Errorf("%w: capture input exceeds MaxCaptureInputBytes=%d",
			ErrResourceLimit, s.limit)
		return s.err
	}
	nextLen := len(s.data) + len(data)
	if s.budget != nil {
		nextCap := cap(s.data)
		if nextLen > nextCap {
			nextCap *= 2
			if nextCap < nextLen {
				nextCap = nextLen
			}
			if int64(nextCap) > s.limit {
				nextCap = int(s.limit)
			}
		}
		if err := s.budget.replace(runtimeCaptureInput, int64(nextCap)); err != nil {
			s.err = err
			return err
		}
		if nextCap > cap(s.data) {
			grown := make([]byte, len(s.data), nextCap)
			copy(grown, s.data)
			s.data = grown
		}
	}
	s.data = append(s.data, data...)
	if len(s.data) > s.peak {
		s.peak = len(s.data)
	}
	if !final {
		return nil
	}
	s.closed = true
	err := run(s.data, s.wrapEmit(emit))
	if s.err != nil {
		return s.err
	}
	if errors.Is(err, ErrScanTerminated) {
		s.terminated = true
		return err
	}
	if err != nil {
		s.err = err
	}
	return err
}

// ScanBytesContext is ScanBytes with bounded cancellation checks before and
// between 32 KiB input chunks. Cancellation is sticky until Reset.
func (s *CaptureScanner) ScanBytesContext(
	ctx context.Context,
	data []byte,
	final bool,
	emit func(CaptureMatch) bool,
) error {
	if s == nil || s.scan == nil {
		return ErrInvalidCaptureScanner
	}
	if s.err != nil {
		return s.err
	}
	if err := scanContextError(ctx); err != nil {
		return s.cancelScan(err)
	}
	run := func(input []byte, callback func(CaptureMatch) bool) error {
		return s.scanInputContext(ctx, input, callback)
	}
	if len(data) == 0 {
		err := s.scanBytes(data, final, emit, run)
		if errors.Is(err, ErrScanCanceled) {
			return s.cancelScan(err)
		}
		return err
	}
	for offset := 0; offset < len(data); {
		if err := scanContextError(ctx); err != nil {
			return s.cancelScan(err)
		}
		end := offset + scanContextChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunkFinal := final && end == len(data)
		err := s.scanBytes(data[offset:end], chunkFinal, emit, run)
		if err != nil {
			if errors.Is(err, ErrScanCanceled) {
				return s.cancelScan(err)
			}
			return err
		}
		offset = end
	}
	return nil
}

func (s *CaptureScanner) cancelScan(err error) error {
	if s == nil || err == nil {
		return err
	}
	if s.err == nil {
		s.err = err
	}
	s.terminated = true
	return s.err
}

// ScanVectored appends chunks as one logical input and emits captures after
// the final chunk. Empty chunks are accepted.
func (s *CaptureScanner) ScanVectored(chunks [][]byte, emit func(CaptureMatch) bool) error {
	return s.ScanVectoredContext(context.Background(), chunks, emit)
}

// ScanVectoredContext appends chunks as one logical input with bounded
// cancellation checks between input chunks.
func (s *CaptureScanner) ScanVectoredContext(
	ctx context.Context,
	chunks [][]byte,
	emit func(CaptureMatch) bool,
) error {
	for _, chunk := range chunks {
		if err := s.ScanBytesContext(ctx, chunk, false, emit); err != nil {
			return err
		}
	}
	return s.ScanBytesContext(ctx, nil, true, emit)
}

// ScanReader appends bytes until EOF and then emits complete-input captures.
// Bytes returned together with a non-EOF error are retained and can be
// followed by another ScanReader call. Reader errors are not swallowed.
func (s *CaptureScanner) ScanReader(reader io.Reader, emit func(CaptureMatch) bool) error {
	return s.ScanReaderContext(context.Background(), reader, emit)
}

// ScanReaderContext appends bytes until EOF while checking ctx before each
// Reader call and between bounded input chunks. It cannot interrupt a Reader
// blocked inside Read.
func (s *CaptureScanner) ScanReaderContext(
	ctx context.Context,
	reader io.Reader,
	emit func(CaptureMatch) bool,
) error {
	if reader == nil {
		return fmt.Errorf("%w: nil reader", ErrInvalidCaptureScanner)
	}
	if s == nil || s.scan == nil {
		return ErrInvalidCaptureScanner
	}
	if s.err != nil {
		return s.err
	}
	if s.terminated {
		return ErrScanTerminated
	}
	if s.closed {
		return ErrClosedStream
	}
	buffer := make([]byte, 32*1024)
	emptyReads := 0
	for {
		if err := scanContextError(ctx); err != nil {
			return s.cancelScan(err)
		}
		n, err := reader.Read(buffer)
		if n < 0 || n > len(buffer) {
			return fmt.Errorf("%w: reader returned invalid Read count %d for buffer of %d",
				ErrInvalidCaptureScanner, n, len(buffer))
		}
		if n > 0 {
			emptyReads = 0
			final := err == io.EOF
			if scanErr := s.ScanBytesContext(ctx, buffer[:n], final, emit); scanErr != nil {
				return scanErr
			}
			if final {
				return nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return s.ScanBytesContext(ctx, nil, true, emit)
			}
			return err
		}
		if n == 0 {
			emptyReads++
			if emptyReads == 100 {
				return io.ErrNoProgress
			}
		}
	}
}

// Reset discards retained input, captures and terminal state while retaining
// the scanner's input buffer capacity for reuse.
func (s *CaptureScanner) Reset() {
	if s == nil {
		return
	}
	s.data = s.data[:0]
	s.peak = 0
	s.emittedMatches = 0
	if s.budget != nil {
		s.budget.reset()
		_ = s.budget.replace(runtimeCaptureInput, int64(cap(s.data)))
	}
	s.closed = false
	s.terminated = false
	s.err = nil
}

// Stats returns retained capture-input counters since construction or the
// most recent Reset.
func (s *CaptureScanner) Stats() CaptureScannerStats {
	if s == nil {
		return CaptureScannerStats{}
	}
	reason := ScanTerminationNone
	if errors.Is(s.err, ErrScanCanceled) {
		reason = ScanTerminationCanceled
	} else if s.terminated {
		reason = ScanTerminationCallback
	} else if errors.Is(s.err, ErrResourceLimit) {
		reason = ScanTerminationResourceLimit
	}
	return CaptureScannerStats{
		BufferedBytes:     len(s.data),
		PeakBufferedBytes: s.peak,
		EmittedMatches:    s.emittedMatches,
		TerminationReason: reason,
	}
}

func (s *CaptureScanner) wrapEmit(emit func(CaptureMatch) bool) func(CaptureMatch) bool {
	if s == nil || emit == nil {
		return emit
	}
	return func(match CaptureMatch) bool {
		if s.outputLimit > 0 && s.emittedMatches >= uint64(s.outputLimit) {
			s.err = fmt.Errorf("%w: output callback count exceeds MaxOutputMatches=%d",
				ErrResourceLimit, s.outputLimit)
			return false
		}
		s.emittedMatches++
		return emit(match)
	}
}

// BufferedBytes reports the retained complete-input size.
func (s *CaptureScanner) BufferedBytes() int {
	if s == nil {
		return 0
	}
	return len(s.data)
}
