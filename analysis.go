package acregexp

import (
	"context"
	"fmt"
	"regexp/syntax"
	"unicode"
	"unicode/utf8"
)

// AnalyzeExpression returns compile-time information for one expression.
// Combination expressions are identified but are not resolved against a
// pattern set; Compile is required to validate their referenced IDs.
func AnalyzeExpression(expression Expression) (info ExpressionInfo, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			info = ExpressionInfo{}
			err = fmt.Errorf("acregexp: expression analysis panic prevented: %v", recovered)
		}
	}()
	if expression.Flags&^knownFlags != 0 {
		return ExpressionInfo{}, fmt.Errorf("acregexp: unknown expression flags: %#x", expression.Flags&^knownFlags)
	}
	if expression.Flags&FlagCombination != 0 {
		if expression.Flags&FlagLiteral != 0 {
			return ExpressionInfo{}, fmt.Errorf("acregexp: FlagLiteral cannot be combined with FlagCombination")
		}
		return ExpressionInfo{
			ID:          expression.ID,
			Flags:       expression.Flags,
			Combination: true,
		}, nil
	}
	compileOptions, err := normalizeCompileOptions(CompileOptions{Mode: ModeBlock})
	if err != nil {
		return ExpressionInfo{}, err
	}
	db, err := Compile([]Expression{expression}, compileOptions)
	if err != nil {
		return ExpressionInfo{}, err
	}
	pattern := expression.Pattern
	sourcePatternBytes := len(pattern)
	if expression.Flags&FlagLiteral != 0 {
		pattern, err = literalExpressionPattern(pattern, expression.Flags)
		if err != nil {
			return ExpressionInfo{}, err
		}
	}
	rx, flags, special, err :=
		preparePatternWithSourceLimitsContext(
			context.Background(), pattern, sourcePatternBytes, expression.Flags, compileOptions,
		)
	if err != nil {
		return ExpressionInfo{}, err
	}
	meta := patternMeta{Flags: flags}
	_, literal := fastLiteral(rx, meta, special)
	minWidth, maxWidth := expressionWidthBounds(rx, flags&FlagUTF8 != 0, special)
	info = ExpressionInfo{
		ID:               expression.ID,
		Flags:            flags,
		MinWidth:         minWidth,
		MaxWidth:         maxWidth,
		CanMatchEmpty:    nullable(rx, special),
		Literal:          literal,
		UnorderedMatches: expressionHasUnorderedMatches(rx, special),
		MatchesAtEOD:     expressionCanMatch(rx, special),
		MatchesOnlyAtEOD: expressionMatchesOnlyAtEOD(rx, special),
	}
	if ext := expression.Extensions; ext != nil && (ext.HasEditDistance || ext.HasHammingDistance) {
		info.CanMatchEmpty = approximateAcceptsEmpty(db.states, db.byteStarts[0], db.patterns[0].Accept)
	}
	applyExpressionInfoExtensions(&info, expression.Extensions)
	return info, nil
}

func applyExpressionInfoExtensions(info *ExpressionInfo, ext *ExpressionExtensions) {
	if info == nil || ext == nil {
		return
	}
	canMatchEmpty := info.CanMatchEmpty
	if ext.HasEditDistance {
		distance := uint64(ext.EditDistance)
		if distance >= info.MinWidth {
			info.MinWidth = 0
		} else {
			info.MinWidth -= distance
		}
		info.MaxWidth = addMaxWidth(info.MaxWidth, distance)
	}
	if ext.HasMinLength && ext.MinLength > info.MinWidth {
		info.MinWidth = ext.MinLength
	}
	if ext.HasMinLength && ext.MinLength != 0 {
		canMatchEmpty = false
	}
	if ext.HasMaxLength && (info.MaxWidth == UnboundedWidth || ext.MaxLength < info.MaxWidth) {
		info.MaxWidth = ext.MaxLength
	}
	info.CanMatchEmpty = canMatchEmpty
}

func expressionWidthBounds(rx *syntax.Regexp, utf8Mode bool, special specialTokens) (uint64, uint64) {
	switch rx.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, 0
	case syntax.OpLiteral:
		var minWidth, maxWidth uint64
		for _, r := range rx.Rune {
			minPart, maxPart := runeWidthBounds(r, utf8Mode, special)
			if utf8Mode && rx.Flags&syntax.FoldCase != 0 && !special.is(r) {
				for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
					lo, hi := runeWidthBounds(folded, true, special)
					if lo < minPart {
						minPart = lo
					}
					if hi > maxPart {
						maxPart = hi
					}
				}
			}
			minWidth = addWidth(minWidth, minPart)
			maxWidth = addMaxWidth(maxWidth, maxPart)
		}
		return minWidth, maxWidth
	case syntax.OpCharClass:
		return classWidthBounds(rx.Rune, utf8Mode)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		if utf8Mode {
			return 1, 4
		}
		return 1, 1
	case syntax.OpCapture:
		return expressionWidthBounds(rx.Sub[0], utf8Mode, special)
	case syntax.OpConcat:
		var minWidth, maxWidth uint64
		for _, sub := range rx.Sub {
			minPart, maxPart := expressionWidthBounds(sub, utf8Mode, special)
			minWidth = addWidth(minWidth, minPart)
			maxWidth = addMaxWidth(maxWidth, maxPart)
		}
		return minWidth, maxWidth
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return 0, 0
		}
		minWidth, maxWidth := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		for _, sub := range rx.Sub[1:] {
			minPart, maxPart := expressionWidthBounds(sub, utf8Mode, special)
			if minPart < minWidth {
				minWidth = minPart
			}
			if maxWidth != UnboundedWidth && maxPart > maxWidth {
				maxWidth = maxPart
			}
			if maxPart == UnboundedWidth {
				maxWidth = UnboundedWidth
			}
		}
		return minWidth, maxWidth
	case syntax.OpStar:
		return 0, UnboundedWidth
	case syntax.OpQuest:
		_, maxWidth := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		return 0, maxWidth
	case syntax.OpPlus:
		minWidth, _ := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		return minWidth, UnboundedWidth
	case syntax.OpRepeat:
		minPart, maxPart := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		minWidth := multiplyWidth(minPart, uint64(rx.Min))
		if rx.Max < 0 || maxPart == UnboundedWidth {
			return minWidth, UnboundedWidth
		}
		return minWidth, multiplyWidth(maxPart, uint64(rx.Max))
	default:
		return 0, UnboundedWidth
	}
}

func runeWidthBounds(r rune, utf8Mode bool, special specialTokens) (uint64, uint64) {
	switch r {
	case special.crNotLF, special.resetStart, special.endBeforeFinalNL:
		return 0, 0
	case special.grapheme:
		if utf8Mode {
			return 1, UnboundedWidth
		}
		return 0, 0
	case special.horizontal, special.notHorizontal, special.vertical, special.notVertical:
		if utf8Mode {
			return 1, 4
		}
		return 1, 1
	case special.anyByte:
		return 1, 1
	}
	if !utf8Mode {
		return 1, 1
	}
	width := utf8.RuneLen(r)
	if width < 1 {
		width = 3
	}
	return uint64(width), uint64(width)
}

func classWidthBounds(ranges []rune, utf8Mode bool) (uint64, uint64) {
	if !utf8Mode {
		return 1, 1
	}
	minWidth := uint64(4)
	maxWidth := uint64(1)
	for i := 0; i+1 < len(ranges); i += 2 {
		start, end := ranges[i], ranges[i+1]
		partMin, partMax := runeRangeWidthBounds(start, end)
		if partMin < minWidth {
			minWidth = partMin
		}
		if partMax > maxWidth {
			maxWidth = partMax
		}
	}
	if minWidth == 4 && maxWidth == 1 {
		return 0, 0
	}
	return minWidth, maxWidth
}

func runeRangeWidthBounds(start, end rune) (uint64, uint64) {
	minWidth := uint64(4)
	maxWidth := uint64(1)
	for _, boundary := range []struct {
		lo, hi rune
		width  uint64
	}{
		{0, 0x7f, 1},
		{0x80, 0x7ff, 2},
		{0x800, 0xffff, 3},
		{0x10000, utf8.MaxRune, 4},
	} {
		if end < boundary.lo || start > boundary.hi {
			continue
		}
		if boundary.width < minWidth {
			minWidth = boundary.width
		}
		if boundary.width > maxWidth {
			maxWidth = boundary.width
		}
	}
	return minWidth, maxWidth
}

func addWidth(left, right uint64) uint64 {
	if left == UnboundedWidth || right == UnboundedWidth || left > UnboundedWidth-right {
		return UnboundedWidth
	}
	return left + right
}

func addMaxWidth(left, right uint64) uint64 {
	return addWidth(left, right)
}

func multiplyWidth(value, factor uint64) uint64 {
	if value == UnboundedWidth || factor != 0 && value > UnboundedWidth/factor {
		return UnboundedWidth
	}
	return value * factor
}

func expressionCanMatch(rx *syntax.Regexp, special specialTokens) bool {
	switch rx.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary, syntax.OpLiteral, syntax.OpCharClass,
		syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCapture:
		return expressionCanMatch(rx.Sub[0], special)
	case syntax.OpConcat:
		for _, sub := range rx.Sub {
			if !expressionCanMatch(sub, special) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range rx.Sub {
			if expressionCanMatch(sub, special) {
				return true
			}
		}
		return false
	case syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpPlus:
		return expressionCanMatch(rx.Sub[0], special)
	case syntax.OpRepeat:
		return rx.Min == 0 || expressionCanMatch(rx.Sub[0], special)
	default:
		return false
	}
}

func expressionHasUnorderedMatches(rx *syntax.Regexp, special specialTokens) bool {
	if rx.Op == syntax.OpLiteral {
		for _, r := range rx.Rune {
			if r == special.resetStart || r == special.endBeforeFinalNL {
				return true
			}
		}
		return false
	}
	switch rx.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpCapture:
		return expressionHasUnorderedMatches(rx.Sub[0], special)
	default:
		for _, sub := range rx.Sub {
			if expressionHasUnorderedMatches(sub, special) {
				return true
			}
		}
		return false
	}
}

func expressionMatchesOnlyAtEOD(rx *syntax.Regexp, special specialTokens) bool {
	switch rx.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine,
		syntax.OpEndLine, syntax.OpBeginText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary, syntax.OpCharClass,
		syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return false
	case syntax.OpEndText:
		return true
	case syntax.OpLiteral:
		if len(rx.Rune) == 0 || rx.Rune[len(rx.Rune)-1] != special.endBeforeFinalNL {
			return false
		}
		return true
	case syntax.OpCapture:
		return expressionMatchesOnlyAtEOD(rx.Sub[0], special)
	case syntax.OpConcat:
		if len(rx.Sub) == 0 {
			return false
		}
		for _, sub := range rx.Sub {
			if !expressionCanMatch(sub, special) {
				return false
			}
		}
		return expressionMatchesOnlyAtEOD(rx.Sub[len(rx.Sub)-1], special)
	case syntax.OpAlternate:
		found := false
		for _, sub := range rx.Sub {
			if !expressionCanMatch(sub, special) {
				continue
			}
			found = true
			if !expressionMatchesOnlyAtEOD(sub, special) {
				return false
			}
		}
		return found
	case syntax.OpStar, syntax.OpQuest:
		return false
	case syntax.OpPlus:
		return expressionMatchesOnlyAtEOD(rx.Sub[0], special)
	case syntax.OpRepeat:
		return rx.Min != 0 && expressionMatchesOnlyAtEOD(rx.Sub[0], special)
	default:
		return false
	}
}
