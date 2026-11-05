package acregexp

import (
	"context"
	"fmt"
)

// DatabaseCaptureOptions controls the legacy all-endpoint capture slow path.
// Zero MaxCaptureBytes selects the same 64 MiB confirmation budget as the
// plan-level capture API.
type DatabaseCaptureOptions struct {
	MaxCaptureBytes int64
	// MaxCaptureInputBytes bounds retained input for a complete-input
	// capture call or Database.NewCaptureScanner. Zero selects 64 MiB.
	MaxCaptureInputBytes int64
	// MaxOutputMatches bounds callbacks for one complete capture call or
	// Database.NewCaptureScanner. Zero disables this output budget.
	MaxOutputMatches int64
}

// NewCaptureScanner returns an independent bounded complete-input capture
// scanner with legacy Database all-endpoint semantics.
func (d *Database) NewCaptureScanner() *CaptureScanner {
	scanner, err := d.NewCaptureScannerWithOptions(DatabaseCaptureOptions{})
	if err != nil {
		return nil
	}
	return scanner
}

// NewCaptureScannerWithOptions is NewCaptureScanner with explicit confirmation
// and retained-input budgets.
func (d *Database) NewCaptureScannerWithOptions(
	options DatabaseCaptureOptions,
) (*CaptureScanner, error) {
	if d == nil {
		return nil, ErrInvalidDatabase
	}
	if err := validateDatabaseCaptureOptions(options); err != nil {
		return nil, err
	}
	limit := options.MaxCaptureInputBytes
	if limit == 0 {
		limit = defaultMaxCaptureInputBytes
	}
	scanner := newCaptureScanner(func(data []byte, emit func(CaptureMatch) bool) error {
		return d.ScanCapturesWithOptions(data, options, emit)
	}, limit)
	if scanner == nil {
		return nil, ErrInvalidCaptureScanner
	}
	scanner.outputLimit = options.MaxOutputMatches
	scanner.scanContext = func(
		ctx context.Context,
		data []byte,
		emit func(CaptureMatch) bool,
	) error {
		return d.ScanCapturesWithOptionsContext(ctx, data, options, emit)
	}
	return scanner, nil
}

// ScanCaptures scans a complete input with legacy Database semantics and
// confirms every ordinary rule match, including multiple end positions for
// the same rule and start. It does not apply Program priority arbitration.
//
// Capture metadata is retained only for databases built by Compile or the
// literal compile helpers. A database restored from the legacy serialized
// format has no source expressions and returns ErrCaptureUnavailable when a
// non-nil callback is supplied. Logical combinations, approximate rules and
// match-start reset rules (\K) return ErrCaptureUnavailable if they produce a
// result because their legacy callback result does not retain enough
// information for exact capture confirmation.
func (d *Database) ScanCaptures(data []byte, emit func(CaptureMatch) bool) error {
	return d.ScanCapturesContext(context.Background(), data, emit)
}

// ScanCapturesContext is ScanCaptures with bounded cancellation checks around
// the legacy scan and each capture confirmation.
func (d *Database) ScanCapturesContext(
	ctx context.Context,
	data []byte,
	emit func(CaptureMatch) bool,
) error {
	return d.ScanCapturesWithOptionsContext(ctx, data, DatabaseCaptureOptions{}, emit)
}

// ScanCapturesWithOptions is ScanCaptures with an explicit confirmation
// workspace budget.
func (d *Database) ScanCapturesWithOptions(
	data []byte,
	options DatabaseCaptureOptions,
	emit func(CaptureMatch) bool,
) error {
	return d.ScanCapturesWithOptionsContext(context.Background(), data, options, emit)
}

// ScanCapturesWithOptionsContext is ScanCapturesWithOptions with bounded
// cancellation checks around the legacy scan and each capture confirmation.
func (d *Database) ScanCapturesWithOptionsContext(
	ctx context.Context,
	data []byte,
	options DatabaseCaptureOptions,
	emit func(CaptureMatch) bool,
) error {
	if d == nil {
		return ErrInvalidDatabase
	}
	if err := validateDatabaseCaptureOptions(options); err != nil {
		return err
	}
	if err := scanContextError(ctx); err != nil {
		return err
	}
	if emit == nil {
		return d.scanCompleteContext(ctx, data, nil)
	}
	inputLimit := options.MaxCaptureInputBytes
	if inputLimit == 0 {
		inputLimit = defaultMaxCaptureInputBytes
	}
	if int64(len(data)) > inputLimit {
		return fmt.Errorf("%w: capture input exceeds MaxCaptureInputBytes=%d",
			ErrResourceLimit, inputLimit)
	}
	if len(d.captureExpressions) == 0 {
		return ErrCaptureUnavailable
	}
	remaining := options.MaxCaptureBytes
	if remaining == 0 {
		remaining = defaultMaxCaptureBytes
	}
	charge := int64(len(d.captureExpressions))*64 + 128
	if charge > remaining {
		return fmt.Errorf("%w: capture rule index exceeds MaxCaptureBytes", ErrResourceLimit)
	}
	remaining -= charge
	indexes := make(map[uint32]int, len(d.captureExpressions))
	for index, expression := range d.captureExpressions {
		indexes[expression.ID] = index
	}
	verifiers := make([]*captureVerifier, len(d.captureExpressions))
	validated := make([]bool, len(d.captureExpressions))
	var emitted uint64
	handler := func(match Match) error {
		if err := scanContextError(ctx); err != nil {
			return err
		}
		index, ok := indexes[match.ID]
		if !ok {
			return fmt.Errorf("%w: match id=%d has no source expression", ErrCaptureUnavailable, match.ID)
		}
		expression := d.captureExpressions[index]
		if expression.Flags&FlagCombination != 0 {
			return fmt.Errorf("%w: logical combination id=%d has no capture path",
				ErrCaptureUnavailable, expression.ID)
		}
		if expression.Flags&FlagPrefilter != 0 {
			return fmt.Errorf("%w: prefilter expression id=%d may produce false positives",
				ErrCaptureUnavailable, expression.ID)
		}
		if expression.Extensions != nil &&
			(expression.Extensions.HasEditDistance || expression.Extensions.HasHammingDistance) {
			return fmt.Errorf("%w: approximate expression id=%d has no exact capture path",
				ErrCaptureUnavailable, expression.ID)
		}
		if !validated[index] {
			reset, err := captureExpressionUsesReset(expression)
			if err != nil {
				return err
			}
			if reset {
				return fmt.Errorf("%w: expression id=%d uses \\K without a retained search origin",
					ErrCaptureUnavailable, expression.ID)
			}
			validated[index] = true
		}
		verifier := verifiers[index]
		if verifier == nil {
			if err := scanContextError(ctx); err != nil {
				return err
			}
			var verifierCharge int64
			var err error
			verifier, verifierCharge, err = compileCaptureExpression(
				expression, Options{}, remaining)
			if err != nil {
				return err
			}
			remaining -= verifierCharge
			verifiers[index] = verifier
		}
		if err := scanContextError(ctx); err != nil {
			return err
		}
		confirmMatch := match
		confirmMatch.RuleID = match.ID
		confirmMatch.Start = int64(match.From)
		confirmMatch.End = int64(match.To)
		captures, err := verifier.confirmContext(ctx, data, match.From, confirmMatch)
		if err != nil {
			return err
		}
		if options.MaxOutputMatches > 0 && emitted >= uint64(options.MaxOutputMatches) {
			return fmt.Errorf("%w: output callback count exceeds MaxOutputMatches=%d",
				ErrResourceLimit, options.MaxOutputMatches)
		}
		emitted++
		if !emit(CaptureMatch{
			Match: Match{
				ID:     match.ID,
				From:   match.From,
				To:     match.To,
				Flags:  match.Flags,
				RuleID: match.ID,
				Start:  int64(match.From),
				End:    int64(match.To),
			},
			Captures: captures,
		}) {
			return ErrScanTerminated
		}
		if err := scanContextError(ctx); err != nil {
			return err
		}
		return nil
	}
	return d.scanCompleteContext(ctx, data, handler)
}

func validateDatabaseCaptureOptions(options DatabaseCaptureOptions) error {
	if options.MaxCaptureBytes < 0 {
		return fmt.Errorf("%w: MaxCaptureBytes cannot be negative", ErrInvalidDatabase)
	}
	if options.MaxCaptureInputBytes < 0 {
		return fmt.Errorf("%w: MaxCaptureInputBytes cannot be negative", ErrInvalidDatabase)
	}
	if options.MaxOutputMatches < 0 {
		return fmt.Errorf("%w: MaxOutputMatches cannot be negative", ErrInvalidDatabase)
	}
	return nil
}

func (d *Database) scanComplete(data []byte, handler MatchHandler) error {
	return d.scanCompleteContext(context.Background(), data, handler)
}

func (d *Database) scanCompleteContext(
	ctx context.Context,
	data []byte,
	handler MatchHandler,
) error {
	if err := scanContextError(ctx); err != nil {
		return err
	}
	wrapped := func(match Match) error {
		if err := scanContextError(ctx); err != nil {
			return err
		}
		if handler == nil {
			return nil
		}
		return handler(match)
	}
	var err error
	switch d.mode {
	case ModeBlock:
		err = d.Scan(data, wrapped)
	case ModeStream:
		stream, openErr := d.OpenStream()
		if openErr != nil {
			return openErr
		}
		if err = stream.Scan(data, wrapped); err != nil {
			return err
		}
		err = stream.Close(wrapped)
	case ModeVectored:
		err = d.ScanVectored([][]byte{data}, wrapped)
	default:
		return ErrInvalidMode
	}
	if err != nil {
		return err
	}
	return scanContextError(ctx)
}

func captureExpressionUsesReset(expression Expression) (bool, error) {
	if expression.Flags&FlagCombination != 0 {
		return false, nil
	}
	pattern := expression.Pattern
	flags := expression.Flags | FlagAllowEmpty
	if flags&FlagLiteral != 0 {
		var err error
		pattern, err = literalExpressionPattern(pattern, flags)
		if err != nil {
			return false, err
		}
		flags &^= FlagLiteral
	}
	var err error
	pattern, flags, err = rewriteControlVerbs(pattern, flags)
	if err != nil {
		return false, err
	}
	pattern = rewriteExtendedSyntax(pattern)
	rx, _, special, err := parsePattern(pattern, flags)
	if err != nil {
		return false, err
	}
	return regexpContainsRune(rx, special.resetStart), nil
}

func cloneExpressionMetadata(expressions []Expression) []Expression {
	if len(expressions) == 0 {
		return nil
	}
	out := make([]Expression, len(expressions))
	for index, expression := range expressions {
		out[index] = expression
		if expression.Extensions != nil {
			extensions := *expression.Extensions
			out[index].Extensions = &extensions
		}
	}
	return out
}
