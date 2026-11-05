package acregexp

import "context"

const legacyScanContextChunkBytes = 32 * 1024

func scanRuntimeContext(
	ctx context.Context,
	rt *runtimeState,
	data []byte,
	handler MatchHandler,
	final bool,
) error {
	if rt == nil {
		return ErrInvalidDatabase
	}
	if err := scanContextError(ctx); err != nil {
		return err
	}
	if len(data) == 0 {
		return rt.scan(nil, handler, final)
	}
	for offset := 0; offset < len(data); {
		if err := scanContextError(ctx); err != nil {
			return err
		}
		end := offset + legacyScanContextChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunkFinal := final && end == len(data)
		if err := rt.scan(data[offset:end], handler, chunkFinal); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

func scanRuntimeVectoredContext(
	ctx context.Context,
	rt *runtimeState,
	chunks [][]byte,
	handler MatchHandler,
) error {
	if rt == nil {
		return ErrInvalidDatabase
	}
	if err := scanContextError(ctx); err != nil {
		return err
	}
	for _, chunk := range chunks {
		if err := scanRuntimeContext(ctx, rt, chunk, handler, false); err != nil {
			return err
		}
	}
	return scanRuntimeContext(ctx, rt, nil, handler, true)
}

// ScanContext executes a block scan while checking ctx before and between
// bounded input chunks. A canceled call is one-shot because block scans own
// their runtime state; use a new call to start a new scan.
func (d *Database) ScanContext(
	ctx context.Context,
	data []byte,
	handler MatchHandler,
) error {
	if d == nil || d.mode != ModeBlock {
		return ErrInvalidMode
	}
	return scanRuntimeContext(ctx, newRuntime(d), data, handler, true)
}

// ScanVectoredContext executes a logical vectored scan while checking ctx
// before and between bounded input chunks.
func (d *Database) ScanVectoredContext(
	ctx context.Context,
	chunks [][]byte,
	handler MatchHandler,
) error {
	if d == nil || d.mode != ModeVectored {
		return ErrInvalidMode
	}
	return scanRuntimeVectoredContext(ctx, newRuntime(d), chunks, handler)
}

// ScanWithScratchContext is the context-aware form of ScanWithScratch.
// Scratch state is reset before the call and can be reused after cancellation.
func (d *Database) ScanWithScratchContext(
	ctx context.Context,
	scratch *Scratch,
	data []byte,
	handler MatchHandler,
) error {
	if d == nil || d.mode != ModeBlock || scratch == nil || scratch.db != d {
		return ErrInvalidMode
	}
	if err := scratch.Reset(); err != nil {
		return err
	}
	return scanRuntimeContext(ctx, scratch.rt, data, handler, true)
}

// ScanVectoredWithScratchContext is the context-aware form of
// ScanVectoredWithScratch.
func (d *Database) ScanVectoredWithScratchContext(
	ctx context.Context,
	scratch *Scratch,
	chunks [][]byte,
	handler MatchHandler,
) error {
	if d == nil || d.mode != ModeVectored || scratch == nil || scratch.db != d {
		return ErrInvalidMode
	}
	if err := scratch.Reset(); err != nil {
		return err
	}
	return scanRuntimeVectoredContext(ctx, scratch.rt, chunks, handler)
}

// ScanContext appends a stream chunk while checking ctx before and between
// bounded input chunks. Cancellation affects only the current call; the
// stream remains open and may be resumed or reset by the caller.
func (s *Stream) ScanContext(
	ctx context.Context,
	data []byte,
	handler MatchHandler,
) error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	return scanRuntimeContext(ctx, s.rt, data, handler, false)
}

// CloseContext finalizes a stream after checking ctx. Finalization has no
// caller input to subdivide, so cancellation cannot interrupt the final
// runtime closure once it has started.
func (s *Stream) CloseContext(
	ctx context.Context,
	handler MatchHandler,
) error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	if err := scanContextError(ctx); err != nil {
		return err
	}
	return s.Close(handler)
}
