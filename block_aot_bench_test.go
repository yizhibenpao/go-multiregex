package acregexp

import (
	"context"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
)

var blockAOTBenchmarkResult bool

// These are independent kernel microbenchmarks, not the Database G1 path.
// Profile collection is opt-in and starts AFTER plan construction.
func BenchmarkBlockAOTKernel(b *testing.B) {
	db := blockAOTPerexDatabase(b)
	p, _, err := CompileBlockAOT(context.Background(), db, BlockAOTOptions{})
	if err != nil || p == nil {
		b.Fatalf("kernel plan: %v", err)
	}
	if file := os.Getenv("ASKY_P1_CPU_PROFILE"); file != "" {
		f, err := os.Create(file)
		if err != nil {
			b.Fatal(err)
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			b.Fatal(err)
		}
		defer pprof.StopCPUProfile()
	}
	for _, length := range []int{0, 8, 16, 24, 32, 512, 4096} {
		input := strings.Repeat("!", length)
		b.Run("negative"+strconv.Itoa(length), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			result := false
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result = p.AnyString(input)
			}
			blockAOTBenchmarkResult = result
		})
	}
	for _, test := range []struct{ name, input string }{
		{"prefix-hit", "8.1" + strings.Repeat("!", 509)},
		{"suffix-hit", strings.Repeat("!", 509) + "8.1"},
		{"residual-hit", "libcryptopp.so."},
	} {
		b.Run(test.name, func(b *testing.B) {
			input := []byte(test.input)
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			result := false
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result = p.Any(input)
			}
			blockAOTBenchmarkResult = result
		})
	}
}
