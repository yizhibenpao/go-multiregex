package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestCommandBenchmark(t *testing.T) {
	var out, diagnostic bytes.Buffer
	code := run([]string{"-rules", rulesFile(t, testRules), "-bench", "2"}, strings.NewReader("foo12 bar foo3"), &out, &diagnostic)
	var report struct {
		Measurements []struct {
			Phase   string  `json:"phase"`
			Samples []int64 `json:"samples_ns"`
		} `json:"measurements"`
	}
	err := json.Unmarshal(out.Bytes(), &report)
	if code != 0 || diagnostic.Len() != 0 || err != nil || len(report.Measurements) != 2 || len(report.Measurements[0].Samples) != 2 {
		t.Fatalf("code=%d error=%v out=%s stderr=%s", code, err, &out, &diagnostic)
	}
}

func benchmarkFixture(t testing.TB, rules, input string, n int, stream bool) *benchmarkReport {
	t.Helper()
	set, err := loadRuleSet(strings.NewReader(rules))
	if err != nil {
		t.Fatal(err)
	}
	program, err := set.compile(set.options)
	if err != nil {
		t.Fatal(err)
	}
	report, err := benchmarkRules(set, program, strings.NewReader(input), n, stream)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func checkMeasurement(t testing.TB, result benchmarkMeasurement, n, size int) {
	t.Helper()
	if result.Iterations != n || result.Operations < int64(n) || result.InputBytesPerOp != size ||
		len(result.SamplesNS) != n || result.ElapsedNS < 0 ||
		result.NSPerOp != float64(result.ElapsedNS)/float64(result.Operations) ||
		result.HeapAllocPeak < result.HeapAllocStart ||
		result.HeapAllocPeak < result.HeapAllocEnd ||
		result.HeapInusePeak == 0 ||
		result.SysPeak == 0 {
		t.Fatalf("inconsistent measurement: %+v", result)
	}
	for _, value := range []float64{result.NSPerOp, result.MBPerSecond, result.BytesPerOp, result.AllocsPerOp} {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			t.Fatalf("invalid metric: %+v", result)
		}
	}
	sorted := append([]int64(nil), result.SamplesNS...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, sample := range sorted {
		if sample == 0 {
			t.Fatalf("zero sample is not a measurable duration: %+v", result)
		}
	}
	for _, sample := range sorted {
		if sample < 0 || sample > result.ElapsedNS {
			t.Fatalf("sample outside phase: %+v", result)
		}
	}
	if result.P50NS != sorted[(n*50+99)/100-1] || result.P95NS != sorted[(n*95+99)/100-1] || result.P99NS != sorted[(n*99+99)/100-1] {
		t.Fatalf("wrong nearest-rank percentiles: %+v", result)
	}
	if result.ElapsedNS > 0 {
		want := float64(size) * float64(result.Operations) * 1000 / float64(result.ElapsedNS)
		if result.MBPerSecond != want {
			t.Fatalf("wrong decimal MB/s: got=%v want=%v", result.MBPerSecond, want)
		}
	}
}

func TestBenchmarkMetadataAndColdWork(t *testing.T) {
	for _, tc := range []struct {
		rules, input string
		count        uint64
	}{
		{testRules, "foo12 bar foo3", 3},
		{testRules, "", 0},
		{`{"rules":[{"ID":1,"Expr":""}]}`, "", 1},
		{`{"rules":[{"ID":1,"Expr":"."}]}`, "\x00\xff", 2},
		{`{"rules":[{"ID":1,"Expr":"."}],"options":{"InputMode":1}}`, "é中", 2},
		{`{"rules":[{"ID":1,"Expr":"a\\Kb"}]}`, "ab", 1},
		{`{"rules":[{"ID":1,"Expr":"a+"}],"options":{"MatchMode":0}}`, "aa a", 1},
	} {
		report := benchmarkFixture(t, tc.rules, tc.input, 2, false)
		if report.Schema != 1 || report.GoVersion != runtime.Version() || report.GOOS != runtime.GOOS || report.GOARCH != runtime.GOARCH ||
			report.GOMAXPROCS != runtime.GOMAXPROCS(0) || report.NumCPU != runtime.NumCPU() ||
			report.InputSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(tc.input))) ||
			len(report.RuleSetSHA256) != 64 || len(report.Measurements) != 2 || report.InputBytes != len(tc.input) || report.RuleCount < 1 {
			t.Fatalf("bad metadata: %+v", report)
		}
		compile, scan := report.Measurements[0], report.Measurements[1]
		checkMeasurement(t, compile, 2, 0)
		checkMeasurement(t, scan, 2, len(tc.input))
		if compile.Phase != "compile" || compile.Scan != nil || scan.Phase != "cold-scan" ||
			scan.Scan.Matches != tc.count*uint64(scan.Operations) || scan.Scan.WarmupChunks != 0 ||
			scan.Scan.StatsBefore != nil || scan.Scan.StatsAfterFinal != nil {
			t.Fatalf("wrong cold work: %+v", scan)
		}
	}
	first := benchmarkFixture(t, `{"rules":[{"ID":1,"Expr":"a+"}]}`, "a", 1, false)
	same := benchmarkFixture(t, " \n{\"rules\":[{\"Expr\":\"a+\",\"ID\":1}]} ", "a", 1, false)
	different := benchmarkFixture(t, `{"rules":[{"ID":1,"Expr":"a+"}],"options":{"EnableDFA":true}}`, "a", 1, false)
	if first.RuleSetSHA256 != same.RuleSetSHA256 || first.RuleSetSHA256 == different.RuleSetSHA256 {
		t.Fatal("canonical rule-set identity does not include decoded options or ignores whitespace incorrectly")
	}
}

func TestBenchmarkStreamWorkAndFinalization(t *testing.T) {
	for _, tc := range []struct {
		expr, data    string
		perChunk, end uint64
	}{
		{`ab+`, "ab ", 1, 0},
		{`a+\z`, "a", 0, 1},
		{`中+`, "中 ", 1, 0},
	} {
		raw, _ := json.Marshal(map[string]any{"rules": []any{map[string]any{"ID": 1, "Expr": tc.expr}},
			"options": map[string]any{"EnableDFA": true, "InputMode": 1}})
		report := benchmarkFixture(t, string(raw), tc.data, 3, true)
		scan := report.Measurements[1]
		checkMeasurement(t, scan, 3, len(tc.data))
		detail := scan.Scan
		if scan.Phase != "warm-stream" || detail.WarmupChunks != 4 || detail.Matches != tc.perChunk*uint64(scan.Operations) ||
			detail.FinalMatches != tc.end || detail.StatsBefore == nil || detail.StatsAfterFinal == nil {
			t.Fatalf("wrong warm work: %+v", detail)
		}
		// Independently verify whole-stream matches, including the untimed
		// final callback. Anchored matches cannot be multiplied per chunk.
		want := regexp.MustCompile(tc.expr).FindAllStringIndex(strings.Repeat(tc.data, 4+int(scan.Operations)), -1)
		if detail.WarmupMatches+detail.Matches+detail.FinalMatches != uint64(len(want)) ||
			detail.StatsAfter.ScanSteps <= detail.StatsBefore.ScanSteps {
			t.Fatalf("not an active complete stream: %+v want=%v", detail, want)
		}
	}
	report := benchmarkFixture(t, `{"rules":[{"ID":1,"Expr":"ab+"}],"options":{"EnableDFA":true}}`, "ab ", 3, true)
	detail := report.Measurements[1].Scan
	if !detail.StatsAfter.DFAEligible || detail.StatsAfter.DFAHits <= detail.StatsBefore.DFAHits {
		t.Fatalf("fixture did not retain and use its warmed cache: %+v", detail)
	}
}

func TestBenchmarkFailuresAndLimits(t *testing.T) {
	set, _ := loadRuleSet(strings.NewReader(testRules))
	program, _ := set.compile(set.options)
	for _, input := range []io.Reader{
		commandReaderFunc(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }),
		io.LimitReader(benchmarkZeroReader{}, maxBenchmarkBytes+1),
	} {
		if report, err := benchmarkRules(set, program, input, 1, false); err == nil || report != nil {
			t.Fatalf("accepted failed/oversized input: report=%v err=%v", report, err)
		}
	}
	for _, tc := range []struct {
		rules, data, text string
		stream            bool
	}{
		{testRules, "", "non-empty", true},
		{`{"rules":[{"Expr":"."}],"options":{"InputMode":1}}`, "\xff", "preflight", false},
		{`{"rules":[{"Expr":"a+"}],"options":{"Limits":{"MaxBufferedBytes":1}}}`, "aaa", "preflight", false},
		{`{"rules":[{"Expr":"a+"}],"options":{"Limits":{"MaxBufferedBytes":1}}}`, "a", "warmup", true},
		{`{"rules":[{"Expr":"a.*z|a"}],"options":{"Limits":{"MaxBufferedBytes":3}}}`, "a", "warm-stream iteration 1", true},
	} {
		set, _ := loadRuleSet(strings.NewReader(tc.rules))
		program, _ := set.compile(set.options)
		report, err := benchmarkRules(set, program, strings.NewReader(tc.data), 1, tc.stream)
		if err == nil || report != nil || !strings.Contains(err.Error(), tc.text) {
			t.Fatalf("missing %s error: %v %v", tc.text, report, err)
		}
	}
	set.rules[0].Expr = "["
	if _, err := benchmarkRules(set, program, strings.NewReader("none"), 1, false); err == nil || !strings.Contains(err.Error(), "compile iteration 1") {
		t.Fatalf("compile error hidden: %v", err)
	}
	sentinel := errors.New("operation failed")
	calls := 0
	if _, err := measureBenchmark("scan", 3, 1, func() error {
		calls++
		return sentinel
	}); !errors.Is(err, sentinel) || calls != 1 || !strings.Contains(err.Error(), "iteration 1") {
		t.Fatalf("failure continued or was hidden: %v calls=%d", err, calls)
	}
	calls = 0
	short, err := measureBenchmark("short", 3, 1, func() error {
		calls++
		return nil
	})
	if err != nil || short.Operations < 3 || int64(calls) != short.Operations {
		t.Fatalf("short operation accounting failed: %+v calls=%d err=%v", short, calls, err)
	}
	checkMeasurement(t, short, 3, 1)
	if benchmarkPercentile([]int64{2}, 99) != 2 || benchmarkPercentile([]int64{1, 2, 3, 4}, 50) != 2 {
		t.Fatal("nearest-rank boundary incorrect")
	}
}

type benchmarkZeroReader struct{}

func (benchmarkZeroReader) Read(data []byte) (int, error) {
	clear(data)
	return len(data), nil
}

func TestCommandBenchmarkUsageAndIO(t *testing.T) {
	rules := rulesFile(t, testRules)
	for _, args := range [][]string{
		{"-bench", "0"}, {"-bench", "-1"}, {"-bench", "1000001"}, {"-bench", "1.5"}, {"-bench", "999999999999999999999"},
		{"-bench-stream"}, {"-bench", "1", "-check", "suite"}, {"-bench", "1", "-explain"},
	} {
		var out, diagnostic bytes.Buffer
		code := run(append([]string{"-rules", rules}, args...), commandReaderFunc(func([]byte) (int, error) {
			t.Fatal("invalid usage read input")
			return 0, nil
		}), &out, &diagnostic)
		if code != 2 || out.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatalf("args=%v code=%d out=%s err=%s", args, code, &out, &diagnostic)
		}
	}
	anyRules := rulesFile(t, `{"rules":[{"Expr":"a"}],"options":{"MatchMode":0}}`)
	var out, diagnostic bytes.Buffer
	if code := run([]string{"-rules", anyRules, "-bench", "1", "-bench-stream"}, commandReaderFunc(func([]byte) (int, error) {
		t.Fatal("FindAny stream read input")
		return 0, nil
	}), &out, &diagnostic); code != 2 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "FindAny") {
		t.Fatalf("FindAny warm stream: code=%d out=%s err=%s", code, &out, &diagnostic)
	}
	out.Reset()
	diagnostic.Reset()
	if code := run([]string{"-rules", rules, "-bench", "1"}, commandReaderFunc(func([]byte) (int, error) {
		return 0, io.ErrUnexpectedEOF
	}), &out, &diagnostic); code != 1 || out.Len() != 0 || !strings.Contains(diagnostic.String(), io.ErrUnexpectedEOF.Error()) {
		t.Fatalf("input failure: code=%d out=%s err=%s", code, &out, &diagnostic)
	}
	diagnostic.Reset()
	if code := run([]string{"-rules", rules, "-bench", "1"}, strings.NewReader("bar"), failingCommandWriter{}, &diagnostic); code != 1 || !strings.Contains(diagnostic.String(), io.ErrClosedPipe.Error()) {
		t.Fatalf("output failure: code=%d err=%s", code, &diagnostic)
	}
	out.Reset()
	diagnostic.Reset()
	if code := run([]string{"-rules", rules, "-bench", "2", "-bench-stream", rulesFile(t, "bar ")}, nil, &out, &diagnostic); code != 0 || diagnostic.Len() != 0 {
		t.Fatalf("stream input file: code=%d err=%s", code, &diagnostic)
	}
}

func FuzzBenchmarkWorkload(f *testing.F) {
	f.Add([]byte("aaab"), byte(0))
	f.Add([]byte{255, 0}, byte(1))
	f.Add([]byte{}, byte(3))
	reference := regexp.MustCompile(`ab+`)
	f.Fuzz(func(t *testing.T, data []byte, variant byte) {
		if len(data) > 48 {
			t.Skip()
		}
		ascii := make([]byte, len(data)+1)
		for i, b := range data {
			ascii[i] = "ab!"[b%3]
		}
		ascii[len(data)] = '!'
		n := 1 + int(variant%2)
		stream := variant&2 != 0
		report := benchmarkFixture(t, `{"rules":[{"ID":1,"Expr":"ab+"}],"options":{"EnableDFA":true}}`, string(ascii), n, stream)
		checkMeasurement(t, report.Measurements[0], n, 0)
		scan := report.Measurements[1]
		checkMeasurement(t, scan, n, len(ascii))
		want := uint64(len(reference.FindAllIndex(ascii, -1)))
		if stream {
			if scan.Scan.WarmupMatches+scan.Scan.Matches+scan.Scan.FinalMatches != want*uint64(scan.Operations+4) {
				t.Fatalf("stream count differs from Go regexp: %+v want/chunk=%d", scan.Scan, want)
			}
		} else if scan.Scan.Matches != want*uint64(scan.Operations) {
			t.Fatalf("cold count differs from Go regexp: %+v want/op=%d", scan.Scan, want)
		}
	})
}
