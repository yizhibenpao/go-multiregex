package acregexp

import (
	"bytes"
	"testing"
)

func TestDenseBinaryExecutionProbe(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `func [A-Za-z_][A-Za-z0-9_]*`, Priority: 0},
		{ID: 2, Expr: `ErrResourceLimit`, Priority: 1},
		{ID: 3, Expr: `ScanVectored`, Priority: 2},
		{ID: 4, Expr: `(?m)^//`, Priority: 3},
		{ID: 5, Expr: `go test`, Priority: 4},
		{ID: 6, Expr: `\x4d\x5a`, Priority: 5},
		{ID: 7, Expr: `\x50\x45\x00\x00`, Priority: 6},
		{ID: 8, Expr: `\x00`, Priority: 7},
	}
	program, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
		EnableWM:  true,
		Limits:    Limits{MaxBufferedBytes: 2 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0, 0xff}, 5<<20)
	var matches uint64
	scanner := program.NewScanner()
	err = scanner.ScanBytes(data, true, func(Match) bool {
		matches++
		return true
	})
	t.Logf("matches=%d err=%v stats=%+v", matches, err, scanner.Stats())
	if err != nil || matches != 5<<20 {
		t.Fatalf("one-shot dense binary scan matches=%d err=%v, want %d matches and nil error",
			matches, err, 5<<20)
	}
	if stats := scanner.Stats(); stats.PeakBufferedBytes > 2<<20 {
		t.Fatalf("one-shot dense binary scan exceeded its bounded internal window: peak=%d",
			stats.PeakBufferedBytes)
	}
	if scanner.orderedFallback != nil {
		t.Logf("fallback unresolved=%d pos=%d found=%t haveMatch=%t done=%t",
			scanner.orderedFallback.unresolvedStart(),
			scanner.orderedFallback.pos,
			scanner.orderedFallback.found,
			scanner.orderedFallback.haveMatch,
			scanner.orderedFallback.done)
	}
	chunked := program.NewScanner()
	var chunkedMatches uint64
	var chunkedErr error
	for offset := 0; offset < len(data); {
		end := offset + 32*1024
		if end > len(data) {
			end = len(data)
		}
		chunkedErr = chunked.ScanBytes(data[offset:end], end == len(data), func(Match) bool {
			chunkedMatches++
			return true
		})
		if chunkedErr != nil {
			break
		}
		offset = end
	}
	t.Logf("chunked matches=%d err=%v stats=%+v", chunkedMatches, chunkedErr, chunked.Stats())

	options := Options{
		MatchMode:              FindAllNonOverlapping,
		EnableDFA:              true,
		EnableWM:               true,
		Limits:                 Limits{MaxBufferedBytes: 2 << 20},
		disableExecutionShards: true,
	}
	baseline, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	var baselineMatches uint64
	baselineErr := baseline.NewScanner().ScanBytes(data, true, func(Match) bool {
		baselineMatches++
		return true
	})
	t.Logf("baseline matches=%d err=%v", baselineMatches, baselineErr)
	if baselineErr != nil || baselineMatches != matches {
		t.Fatalf("baseline dense binary scan matches=%d err=%v, sharded matches=%d",
			baselineMatches, baselineErr, matches)
	}
}
