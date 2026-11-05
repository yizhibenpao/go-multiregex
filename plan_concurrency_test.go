package acregexp

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
)

func TestProgramConcurrentScannerIsolation(t *testing.T) {
	cases := []struct {
		name  string
		mode  InputMode
		rules []Rule
		data  []byte
	}{
		{
			name: "byte",
			mode: ByteMode,
			rules: []Rule{
				{ID: 11, Expr: `foo\d+`, Priority: 20},
				{ID: 12, Expr: `(?i:bar)`, Priority: 10},
				{ID: 13, Expr: `\b[a-z]{2,4}\b`, Priority: 30},
				{ID: 14, Expr: `x`, Priority: 40},
			},
			data: []byte("FOO12 bar xx foo7 zzz BAR x"),
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 21, Expr: `(?i:é+)`, Priority: 20},
				{ID: 22, Expr: `(*UCP)\p{L}+`, Priority: 10},
				{ID: 23, Expr: `界+`, Priority: 30},
			},
			data: []byte("éÉ 界界 x"),
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, optimized := range []bool{false, true} {
				name := "baseline"
				if optimized {
					name = "optimized"
				}
				t.Run(name, func(t *testing.T) {
					program, err := CompileSet(tc.rules, Options{
						InputMode:        tc.mode,
						MatchMode:        FindAllNonOverlapping,
						EnableDFA:        optimized,
						EnableWM:         optimized,
						DisablePrefilter: !optimized,
					})
					if err != nil {
						t.Fatal(err)
					}
					want, err := scanProgramChunks(program, tc.data, 0)
					if err != nil {
						t.Fatal(err)
					}
					if len(want) == 0 {
						t.Fatal("concurrency fixture produced no matches")
					}

					const workers = 24
					errCh := make(chan error, workers)
					var wg sync.WaitGroup
					wg.Add(workers)
					for worker := 0; worker < workers; worker++ {
						worker := worker
						go func() {
							defer wg.Done()
							scanner := program.NewScanner()
							if scanner == nil {
								errCh <- errNilScanner
								return
							}
							for round := 0; round < 2; round++ {
								got, err := scanProgramScanner(scanner, tc.data, worker+round)
								if err != nil {
									errCh <- err
									return
								}
								if !reflect.DeepEqual(got, want) {
									errCh <- &concurrencyMismatchError{
										worker: worker,
										round:  round,
										got:    got,
										want:   want,
									}
									return
								}
								scanner.Reset()
							}
						}()
					}
					wg.Wait()
					close(errCh)
					for err := range errCh {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

var errNilScanner = scannerIsolationError("acregexp: NewScanner returned nil")

type scannerIsolationError string

func (e scannerIsolationError) Error() string { return string(e) }

type concurrencyMismatchError struct {
	worker int
	round  int
	got    []Match
	want   []Match
}

func (e *concurrencyMismatchError) Error() string {
	return fmt.Sprintf("acregexp: concurrent scanner result mismatch worker=%d round=%d got=%v want=%v",
		e.worker, e.round, e.got, e.want)
}

func scanProgramChunks(program *Program, data []byte, seed int) ([]Match, error) {
	scanner := program.NewScanner()
	if scanner == nil {
		return nil, errNilScanner
	}
	return scanProgramScanner(scanner, data, seed)
}

func scanProgramScanner(scanner *Scanner, data []byte, seed int) ([]Match, error) {
	var matches []Match
	emit := func(match Match) bool {
		matches = append(matches, match)
		return true
	}
	if len(data) == 0 {
		return matches, scanner.ScanBytes(nil, true, emit)
	}
	for offset := 0; offset < len(data); {
		width := 1 + (seed+offset)%5
		if width > len(data)-offset {
			width = len(data) - offset
		}
		final := offset+width == len(data)
		if err := scanner.ScanBytes(data[offset:offset+width], final, emit); err != nil {
			return nil, err
		}
		offset += width
	}
	return matches, nil
}
