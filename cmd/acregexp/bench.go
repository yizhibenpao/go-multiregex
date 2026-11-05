package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"sort"
	"time"

	"github.com/yizhibenpao/go-multiregex"
)

const (
	maxBenchmarkBytes      = 64 << 20
	maxBenchmarkIterations = 1000000
	benchmarkWarmupChunks  = 4
	benchmarkMinSampleTime = 2 * time.Millisecond
	// Keep a finite bound while allowing the no-op accounting test and very
	// fast scanners to reach the minimum sample duration on fast hosts.
	benchmarkMaxSampleOps = int64(1 << 24)
)

type benchmarkReport struct {
	Schema        int                    `json:"schema"`
	GoVersion     string                 `json:"go_version"`
	GOOS          string                 `json:"goos"`
	GOARCH        string                 `json:"goarch"`
	GOMAXPROCS    int                    `json:"gomaxprocs"`
	NumCPU        int                    `json:"num_cpu"`
	BuildInfo     *debug.BuildInfo       `json:"build_info,omitempty"`
	RuleSetSHA256 string                 `json:"rule_set_sha256"`
	InputSHA256   string                 `json:"input_sha256"`
	RuleCount     int                    `json:"rule_count"`
	InputBytes    int                    `json:"input_bytes"`
	Options       acregexp.Options       `json:"options"`
	Measurements  []benchmarkMeasurement `json:"measurements"`
}

// Heap*Peak fields are the maximum of the pre/post runtime snapshots for this
// measurement. They are intentionally endpoint observations: sampling every
// operation would allocate in the benchmark harness and invalidate the
// zero-allocation warm-stream gate. They are not process RSS or a hard limit.
type benchmarkMeasurement struct {
	Phase           string         `json:"phase"`
	Iterations      int            `json:"iterations"`
	Operations      int64          `json:"operations"`
	InputBytesPerOp int            `json:"input_bytes_per_op"`
	ElapsedNS       int64          `json:"elapsed_ns"`
	NSPerOp         float64        `json:"ns_per_op"`
	MBPerSecond     float64        `json:"mb_per_second"`
	BytesPerOp      float64        `json:"bytes_per_op"`
	AllocsPerOp     float64        `json:"allocs_per_op"`
	P50NS           int64          `json:"p50_ns"`
	P95NS           int64          `json:"p95_ns"`
	P99NS           int64          `json:"p99_ns"`
	HeapAllocStart  uint64         `json:"heap_alloc_start_bytes"`
	HeapAllocEnd    uint64         `json:"heap_alloc_end_bytes"`
	HeapAllocPeak   uint64         `json:"heap_alloc_peak_bytes"`
	HeapInusePeak   uint64         `json:"heap_inuse_peak_bytes"`
	SysPeak         uint64         `json:"sys_peak_bytes"`
	NumGCPeak       uint32         `json:"num_gc_peak"`
	SamplesNS       []int64        `json:"samples_ns"`
	Scan            *benchmarkScan `json:"scan,omitempty"`
}

type benchmarkScan struct {
	Matches         uint64                 `json:"matches"`
	Fingerprint     string                 `json:"fingerprint"`
	WarmupChunks    int                    `json:"warmup_chunks"`
	WarmupMatches   uint64                 `json:"warmup_matches"`
	FinalMatches    uint64                 `json:"final_matches"`
	StatsBefore     *acregexp.ScannerStats `json:"stats_before,omitempty"`
	StatsAfter      acregexp.ScannerStats  `json:"stats_after"`
	StatsAfterFinal *acregexp.ScannerStats `json:"stats_after_final,omitempty"`
}

// This inexpensive ordered checksum is a workload/repeatability check, not a
// collision-free correctness oracle. Its callback cost is included in timings.
type benchmarkSignature struct {
	matches uint64
	hash    uint64
}

func newBenchmarkSignature() benchmarkSignature {
	return benchmarkSignature{hash: 14695981039346656037}
}

func (s *benchmarkSignature) emit(match acregexp.Match) bool {
	s.matches++
	for _, value := range [...]uint64{uint64(match.RuleID), uint64(match.Start), uint64(match.End)} {
		s.hash = (s.hash ^ value) * 1099511628211
	}
	return true
}

func benchmarkRules(set *ruleSet, program *acregexp.Program, input io.Reader, iterations int, stream bool) (*benchmarkReport, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxBenchmarkBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBenchmarkBytes {
		return nil, fmt.Errorf("benchmark input exceeds %d bytes", maxBenchmarkBytes)
	}
	if stream && len(data) == 0 {
		return nil, fmt.Errorf("stream benchmark requires non-empty input")
	}
	expected := newBenchmarkSignature()
	if err := program.NewScanner().ScanBytes(data, true, expected.emit); err != nil {
		return nil, fmt.Errorf("benchmark preflight: %w", err)
	}
	report := &benchmarkReport{
		Schema: 1, GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0), NumCPU: runtime.NumCPU(),
		RuleCount: len(set.rules), InputBytes: len(data), Options: set.options,
		InputSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
	}
	report.BuildInfo, _ = debug.ReadBuildInfo()
	// This fixed all-primitive structure is always JSON-encodable. Hash the
	// decoded rules/options, not whitespace or JSON object-key spelling.
	canonical, _ := json.Marshal(struct {
		Rules   []acregexp.Rule  `json:"rules"`
		Options acregexp.Options `json:"options"`
	}{set.rules, set.options})
	report.RuleSetSHA256 = fmt.Sprintf("%x", sha256.Sum256(canonical))
	var compiled *acregexp.Program
	compile, err := measureBenchmark("compile", iterations, 0, func() error {
		var compileErr error
		compiled, compileErr = set.compile(set.options)
		return compileErr
	})
	runtime.KeepAlive(compiled)
	if err != nil {
		return nil, err
	}
	report.Measurements = append(report.Measurements, compile)
	if stream {
		scanner := program.NewScanner()
		signature := newBenchmarkSignature()
		emit := signature.emit
		for i := 0; i < benchmarkWarmupChunks; i++ {
			if err := scanner.ScanBytes(data, false, emit); err != nil {
				return nil, fmt.Errorf("benchmark warmup: %w", err)
			}
		}
		before := scanner.Stats()
		warmupMatches := signature.matches
		signature = newBenchmarkSignature()
		scan, err := measureBenchmarkPrepared("warm-stream", iterations, len(data), func() error {
			return scanner.ScanBytes(data, false, emit)
		}, func() error {
			// Prime one post-GC scan to materialize any lazy runtime
			// workspace, then reset and replay the documented warmup so
			// the measured stream still starts at the same logical offset.
			if err := scanner.ScanBytes(data, false, emit); err != nil {
				return err
			}
			scanner.Reset()
			signature = newBenchmarkSignature()
			for i := 0; i < benchmarkWarmupChunks; i++ {
				if err := scanner.ScanBytes(data, false, emit); err != nil {
					return err
				}
			}
			before = scanner.Stats()
			warmupMatches = signature.matches
			signature = newBenchmarkSignature()
			return nil
		})
		if err != nil {
			return nil, err
		}
		after := scanner.Stats()
		detail := &benchmarkScan{Matches: signature.matches, Fingerprint: fmt.Sprintf("%016x", signature.hash),
			WarmupChunks: benchmarkWarmupChunks, WarmupMatches: warmupMatches, StatsBefore: &before, StatsAfter: after}
		signature = newBenchmarkSignature()
		if err := scanner.ScanBytes(nil, true, emit); err != nil {
			return nil, fmt.Errorf("benchmark finalization: %w", err)
		}
		detail.FinalMatches = signature.matches
		final := scanner.Stats()
		detail.StatsAfterFinal = &final
		scan.Scan = detail
		report.Measurements = append(report.Measurements, scan)
	} else {
		var scanner *acregexp.Scanner
		var matches uint64
		signature := newBenchmarkSignature()
		emit := signature.emit
		scan, err := measureBenchmark("cold-scan", iterations, len(data), func() error {
			scanner = program.NewScanner()
			signature = newBenchmarkSignature()
			if err := scanner.ScanBytes(data, true, emit); err != nil {
				return err
			}
			if signature != expected {
				return fmt.Errorf("benchmark match signature changed between independent scans")
			}
			matches += signature.matches
			return nil
		})
		if err != nil {
			return nil, err
		}
		scan.Scan = &benchmarkScan{Matches: matches, Fingerprint: fmt.Sprintf("%016x", signature.hash), StatsAfter: scanner.Stats()}
		report.Measurements = append(report.Measurements, scan)
	}
	return report, nil
}

func measureBenchmark(phase string, iterations, size int, operation func() error) (benchmarkMeasurement, error) {
	return measureBenchmarkPrepared(phase, iterations, size, operation, nil)
}

func measureBenchmarkPrepared(
	phase string,
	iterations, size int,
	operation func() error,
	prepare func() error,
) (benchmarkMeasurement, error) {
	if iterations < 1 {
		return benchmarkMeasurement{}, fmt.Errorf("benchmark %s requires at least one iteration", phase)
	}
	result := benchmarkMeasurement{Phase: phase, Iterations: iterations, InputBytesPerOp: size, SamplesNS: make([]int64, iterations)}
	// Allocate harness storage before accounting. Normal GC work triggered
	// inside the operation remains timed; these are process-wide counters.
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result.HeapAllocStart = before.HeapAlloc
	result.HeapAllocPeak = before.HeapAlloc
	result.HeapInusePeak = before.HeapInuse
	result.SysPeak = before.Sys
	result.NumGCPeak = before.NumGC
	if prepare != nil {
		if err := prepare(); err != nil {
			return benchmarkMeasurement{}, fmt.Errorf("benchmark %s iteration 1: %w", phase, err)
		}
		runtime.ReadMemStats(&before)
		result.HeapAllocStart = before.HeapAlloc
		result.HeapAllocPeak = before.HeapAlloc
		result.HeapInusePeak = before.HeapInuse
		result.SysPeak = before.Sys
		result.NumGCPeak = before.NumGC
	}
	start := time.Now()
	var operations int64
	nextSampleOps := int64(1)
	for i := range result.SamplesNS {
		sampleStart := time.Now()
		var sampleOps int64
		var elapsed int64
		for sampleOps < nextSampleOps || elapsed < int64(benchmarkMinSampleTime) {
			if sampleOps >= benchmarkMaxSampleOps {
				return benchmarkMeasurement{}, fmt.Errorf("benchmark %s iteration %d cannot collect a %s sample within %d operations", phase, i+1, benchmarkMinSampleTime, benchmarkMaxSampleOps)
			}
			if err := operation(); err != nil {
				return benchmarkMeasurement{}, fmt.Errorf("benchmark %s iteration %d: %w", phase, i+1, err)
			}
			sampleOps++
			operations++
			elapsed = time.Since(sampleStart).Nanoseconds()
		}
		result.SamplesNS[i] = (elapsed + sampleOps - 1) / sampleOps
		nextSampleOps = sampleOps
	}
	result.ElapsedNS = time.Since(start).Nanoseconds()
	runtime.ReadMemStats(&after)
	result.HeapAllocEnd = after.HeapAlloc
	if after.HeapAlloc > result.HeapAllocPeak {
		result.HeapAllocPeak = after.HeapAlloc
	}
	if after.HeapInuse > result.HeapInusePeak {
		result.HeapInusePeak = after.HeapInuse
	}
	if after.Sys > result.SysPeak {
		result.SysPeak = after.Sys
	}
	if after.NumGC > result.NumGCPeak {
		result.NumGCPeak = after.NumGC
	}
	result.Operations = operations
	result.NSPerOp = float64(result.ElapsedNS) / float64(operations)
	result.BytesPerOp = float64(after.TotalAlloc-before.TotalAlloc) / float64(operations)
	result.AllocsPerOp = float64(after.Mallocs-before.Mallocs) / float64(operations)
	if result.ElapsedNS > 0 {
		result.MBPerSecond = float64(size) * float64(operations) * 1000 / float64(result.ElapsedNS)
	}
	sorted := append([]int64(nil), result.SamplesNS...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	result.P50NS, result.P95NS, result.P99NS = benchmarkPercentile(sorted, 50), benchmarkPercentile(sorted, 95), benchmarkPercentile(sorted, 99)
	return result, nil
}

func benchmarkPercentile(sorted []int64, percent int) int64 {
	return sorted[(len(sorted)*percent+99)/100-1]
}
