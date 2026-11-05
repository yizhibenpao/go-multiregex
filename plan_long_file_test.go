package acregexp

import (
	"fmt"
	"os"
	"testing"
)

func TestPlanLongFile(t *testing.T) {
	if os.Getenv("ACREGEXP_PLAN_LONG") != "1" {
		t.Skip("set ACREGEXP_PLAN_LONG=1 for the actual 16MiB plan-level long-file gate")
	}

	const (
		fileSize  = 16 << 20
		blockSize = 256
	)
	block := make([]byte, blockSize)
	for i := range block[:blockSize-1] {
		block[i] = 'a'
	}
	block[blockSize-1] = 'X'
	path := t.TempDir() + string(os.PathSeparator) + "plan-long.bin"
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for written := 0; written < fileSize; written += len(block) {
		if _, err := file.Write(block); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	const (
		maxBuffered = 1024
		maxReplay   = 32 * 1024
	)
	wantMatches := uint64(fileSize / blockSize * (blockSize - 1))
	for _, enableDFA := range []bool{false, true} {
		t.Run(fmt.Sprintf("dfa=%t", enableDFA), func(t *testing.T) {
			program, err := CompileSet([]Rule{{ID: 1, Expr: `a[^X]*z|a`}}, Options{
				MatchMode: FindAllNonOverlapping,
				EnableDFA: enableDFA,
				Limits: Limits{
					MaxBufferedBytes: maxBuffered,
					MaxReplayBytes:   maxReplay,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			input, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			scanner := program.NewScanner()
			var matches uint64
			err = scanner.ScanReader(input, func(match Match) bool {
				matches++
				return true
			})
			if err != nil {
				t.Fatalf("long-file scan failed: %v", err)
			}
			stats := scanner.Stats()
			if matches != wantMatches {
				t.Fatalf("long-file match count=%d want=%d stats=%+v", matches, wantMatches, stats)
			}
			if stats.BufferedBytes > maxBuffered || stats.PeakBufferedBytes > maxBuffered {
				t.Fatalf("buffer exceeded configured bound: %+v", stats)
			}
			if stats.ReplayBytes > maxReplay {
				t.Fatalf("replay exceeded configured bound: %+v", stats)
			}
			if stats.ScanSteps > uint64(8*fileSize+32) {
				t.Fatalf("long-file work exceeded linear bound: %+v", stats)
			}
			t.Logf("16MiB plan-level file; dfa=%t; matches=%d; buffered=%d/%d; replay=%d/%d; steps=%d",
				enableDFA, matches, stats.PeakBufferedBytes, maxBuffered, stats.ReplayBytes, maxReplay, stats.ScanSteps)
		})
	}
}
