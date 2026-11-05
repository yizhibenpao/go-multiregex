package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"unicode/utf8"
)

func scanResetReuseInput(s *Scanner, data []byte, width int) ([]Match, error) {
	var got []Match
	emit := func(m Match) bool { got = append(got, m); return true }
	if width < 0 {
		err := s.ScanReader(bytes.NewReader(data), emit)
		return got, err
	}
	if width == 0 || len(data) == 0 {
		err := s.ScanBytes(data, true, emit)
		return got, err
	}
	for start := 0; start < len(data); start += width {
		end := min(start+width, len(data))
		if err := s.ScanBytes(data[start:end], end == len(data), emit); err != nil {
			return got, err
		}
	}
	return got, nil
}

func TestScannerResetWorkspaceReuse(t *testing.T) {
	for kind := 0; kind < 3; kind++ {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for config := 0; config < 3; config++ {
				t.Run(fmt.Sprintf("kind=%d/mode=%d/config=%d", kind, mode, config), func(t *testing.T) {
					rules := []Rule{{ID: 1, Expr: `a{0,256}b`}, {ID: 2, Expr: `c+`, Priority: 1}}
					opts := Options{
						MatchMode: mode, DisablePrefilter: config == 0,
						EnableDFA: config != 0, DFAPromoteAfter: 1,
						disableExecutionShards: true,
					}
					if kind == 1 {
						opts.InputMode = UTF8Mode
					} else if kind == 2 {
						rules[1].Expr = `(*UTF8)é+c`
					}
					if config == 2 {
						opts.Limits = Limits{MaxDFAStates: 1, MaxDFABytes: 2048}
					}
					p, err := CompileSet(rules, opts)
					if err != nil {
						t.Fatal(err)
					}
					s := p.NewScanner()
					data := append(bytes.Repeat([]byte("a"), 256), []byte("baaab ééc")...)
					if _, err := scanResetReuseInput(s, data, 1); err != nil {
						t.Fatal(err)
					}
					m := s.ordered
					buffers := [][]orderedThread{m.raw, m.next, m.closure, m.stack}
					pointers := make([]*orderedThread, len(buffers))
					capacities := make([]int, len(buffers))
					for i, buffer := range buffers {
						pointers[i], capacities[i] = &buffer[:cap(buffer)][0], cap(buffer)
					}
					seen := &m.seen[0]
					// Model an imminent generation wrap and a capture callback's
					// private cursor; neither may affect the next input.
					m.stamp = ^uint32(0)
					for i := range m.seen {
						m.seen[i] = 1
					}
					cursor := uint64(99)
					m.captureCursor = &cursor
					s.Reset()
					buffers = [][]orderedThread{s.ordered.raw, s.ordered.next, s.ordered.closure, s.ordered.stack}
					for i, buffer := range buffers {
						if len(buffer) != 0 || cap(buffer) != capacities[i] || &buffer[:cap(buffer)][0] != pointers[i] {
							t.Fatalf("Reset rebuilt or lost grown workspace %d: old_cap=%d new_cap=%d", i, capacities[i], cap(buffer))
						}
					}
					if &s.ordered.seen[0] != seen || s.ordered.stamp != ^uint32(0) {
						t.Fatal("Reset rebuilt deduplication storage or discarded its epoch")
					}
					for _, value := range s.ordered.seen {
						if value != 1 {
							t.Fatal("Reset unnecessarily cleared deduplication storage")
						}
					}
					if s.ordered.buffer != nil || s.ordered.err != nil || s.ordered.captureCursor != nil {
						t.Fatal("Reset retained input, error, or capture state")
					}
					freshStats := p.NewScanner().Stats()
					if !reflect.DeepEqual(s.Stats(), freshStats) {
						t.Fatalf("Reset optimizer state differs from a new scanner: got=%+v want=%+v", s.Stats(), freshStats)
					}
					ref := append([]Rule(nil), rules...)
					if opts.InputMode == UTF8Mode {
						for i := range ref {
							ref[i].Expr = "(*UTF8)" + ref[i].Expr
						}
					}
					for i, input := range []string{"ab", "xééc", "", "aaabcc"} {
						s.Reset()
						want, err := mixedGoOracle(ref, []byte(input), mode)
						if err != nil {
							t.Fatal(err)
						}
						got, err := scanResetReuseInput(s, []byte(input), []int{0, 1, 7, -1}[i])
						if err != nil || !reflect.DeepEqual(got, want) {
							t.Fatalf("reused input=%q got=%v want=%v err=%v", input, got, want, err)
						}
					}
					// A different scanner must still own different mutable arrays.
					other := p.NewScanner()
					if &other.ordered.seen[0] == seen {
						t.Fatal("workspace was shared with a different scanner")
					}
				})
			}
		}
	}
}

func TestScannerResetWorkspaceLifecycle(t *testing.T) {
	for kind := 0; kind < 3; kind++ {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, phase := range []string{"unfinished", "partial-rune", "invalid", "limit", "terminated", "closed"} {
				t.Run(fmt.Sprintf("kind=%d/mode=%d/%s", kind, mode, phase), func(t *testing.T) {
					rules := []Rule{{ID: 1, Expr: `a.*z|a`}}
					opts := Options{MatchMode: mode, EnableDFA: true, Limits: Limits{MaxBufferedBytes: 8}}
					if kind == 1 {
						opts.InputMode = UTF8Mode
					} else if kind == 2 {
						rules = append(rules, Rule{ID: 2, Expr: `(*UTF8)é+`, Priority: 1})
					}
					p, err := CompileSet(rules, opts)
					if err != nil {
						t.Fatal(err)
					}
					s := p.NewScanner()
					switch phase {
					case "unfinished":
						err = s.ScanBytes([]byte("aaaa"), false, nil)
					case "partial-rune":
						err = s.ScanBytes([]byte{0xc3}, false, nil)
					case "invalid":
						err = s.ScanBytes([]byte{0xff}, true, nil)
						if (err != nil) != p.ordered.utf8 {
							t.Fatal("invalid-input fixture did not exercise its compiled input mode")
						}
					case "limit":
						err = s.ScanBytes(append([]byte("a"), bytes.Repeat([]byte("b"), 32)...), false, nil)
						if mode == FindAllNonOverlapping && !errors.Is(err, ErrResourceLimit) {
							t.Fatalf("limit fixture: %v", err)
						}
						if mode == FindAny && err != nil {
							t.Fatalf("FindAny unnecessarily retained non-overlap replay input: %v", err)
						}
					case "terminated":
						err = s.ScanBytes([]byte("az"), true, func(Match) bool { return false })
						if !errors.Is(err, ErrScanTerminated) {
							t.Fatalf("callback fixture: %v", err)
						}
					case "closed":
						err = s.ScanBytes([]byte("az"), true, nil)
						if err == nil && !errors.Is(s.ScanBytes(nil, true, nil), ErrClosedStream) {
							t.Fatal("finalized fixture did not close")
						}
					}
					if err != nil && phase != "invalid" && phase != "limit" && phase != "terminated" {
						t.Fatal(err)
					}
					s.ordered.stamp = ^uint32(0)
					for i := range s.ordered.seen {
						s.ordered.seen[i] = 1
					}
					assertScannerEpochReset(t, s)
					if !reflect.DeepEqual(s.Stats(), p.NewScanner().Stats()) {
						t.Fatal("Reset retained terminal/optimizer counters")
					}
					want, err := orderedGoOracle([]Rule{{ID: 1, Expr: `a.*z|a`}}, []byte("az aaaz"), mode)
					if err != nil {
						t.Fatal(err)
					}
					got, err := scanResetReuseInput(s, []byte("az aaaz"), -1)
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("Reset after %s: got=%v want=%v err=%v", phase, got, want, err)
					}
				})
			}
		}
	}
}

func FuzzScannerResetReuse(f *testing.F) {
	f.Add([]byte("aaaaaz"), []byte("aaab"), uint8(0))
	f.Add([]byte{0xc3}, []byte("éaaab"), uint8(5))
	f.Add([]byte{0xff}, []byte("aébc"), uint8(19))
	f.Add([]byte("aaa"), []byte{}, uint8(255))
	f.Fuzz(func(t *testing.T, history, input []byte, control uint8) {
		if len(history) > 96 || len(input) > 96 {
			t.Skip()
		}
		families := [][]Rule{
			{{ID: 1, Expr: `a{0,64}b`}, {ID: 2, Expr: `a+?`, Priority: 1}},
			{{ID: 1, Expr: `a.*z|a`}, {ID: 2, Expr: `b?`, Priority: 1}},
			{{ID: 1, Expr: `\ba+\b`}, {ID: 2, Expr: `(?:ab|a)*?`, Priority: 1}},
			{{ID: 1, Expr: `a\Kb+?`}, {ID: 2, Expr: `(?:b?|c)`, Priority: 1}},
		}
		rules := families[int(control/8)%len(families)]
		opts := Options{EnableDFA: control&1 != 0, DisablePrefilter: control&2 != 0,
			DFAPromoteAfter:        uint32(1 + control%3),
			disableExecutionShards: true,
			Limits:                 Limits{MaxBufferedBytes: 256, MaxReplayBytes: 1 << 20, MaxDFAStates: 2 + int(control%5), MaxDFABytes: 8192}}
		if control&4 != 0 {
			opts.MatchMode = FindAllNonOverlapping
		}
		switch control / 4 % 3 {
		case 1:
			opts.InputMode = UTF8Mode
		case 2:
			rules = append(rules, Rule{ID: 3, Expr: `(*UTF8)é+?`, Priority: -1})
		}
		p, err := CompileSet(rules, opts)
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		history = append(bytes.Repeat([]byte("a"), int(control%65)), history...)
		_ = s.ScanBytes(history, control&16 != 0, func(Match) bool { return control&32 == 0 })
		ref := append([]Rule(nil), rules...)
		if opts.InputMode == UTF8Mode {
			for i := range ref {
				ref[i].Expr = "(*UTF8)" + ref[i].Expr
			}
		}
		for _, width := range []int{int(control%13) - 1, 0} {
			s.Reset()
			if !reflect.DeepEqual(s.Stats(), p.NewScanner().Stats()) {
				t.Fatal("Reset retained optimizer state from another input")
			}
			got, err := scanResetReuseInput(s, input, width)
			if p.ordered.utf8 && !utf8.Valid(input) {
				if err == nil {
					t.Fatal("Reset hid invalid UTF-8 in a new input")
				}
				continue
			}
			want, oracleErr := mixedGoOracle(ref, input, opts.MatchMode)
			if oracleErr != nil || err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("width=%d rules=%v got=%v want=%v err=%v oracle=%v", width, rules, got, want, err, oracleErr)
			}
		}
	})
}

func BenchmarkScannerResetWorkspace(b *testing.B) {
	for _, repeat := range []int{64, 512, 1000} {
		b.Run(fmt.Sprintf("repeat=%d", repeat), func(b *testing.B) {
			p, err := CompileSet([]Rule{{ID: 1, Expr: fmt.Sprintf(`a{0,%d}b`, repeat)}},
				Options{DisablePrefilter: true})
			if err != nil {
				b.Fatal(err)
			}
			s := p.NewScanner()
			s.Reset()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Reset()
			}
		})
	}
}

func TestUAPCoreResetFullCorpus(t *testing.T) {
	if os.Getenv("ACREGEXP_UAP_FULL") != "1" {
		t.Skip("set ACREGEXP_UAP_FULL=1 for all original inputs with repeated Reset")
	}
	c := loadUAPCore(t)
	scans := 0
	for _, g := range c.Groups {
		rules := uapCoreRules(g)
		for _, cfg := range uapCoreConfigurations() {
			t.Run(g.Name+"/"+cfg.name, func(t *testing.T) {
				opts := cfg.opts
				opts.MatchMode = FindAllNonOverlapping
				p := compileUAPCore(t, rules, opts)
				scanner := p.NewScanner()
				freshStats := scanner.Stats()
				for i, sample := range g.Cases {
					if opts.InputMode == ByteMode && !asciiUAPCore(sample.Input) {
						continue
					}
					scanner.Reset()
					if !reflect.DeepEqual(scanner.Stats(), freshStats) {
						t.Fatalf("case=%d Reset retained counters or optimizer state", i+1)
					}
					width := []int{0, 1, 7, -1}[i%4]
					got, err := scanResetReuseInput(scanner, []byte(sample.Input), width)
					if err != nil || !reflect.DeepEqual(got, sample.Want) {
						t.Fatalf("case=%d width=%d got=%v want=%v err=%v", i+1, width, got, sample.Want, err)
					}
					stats := scanner.Stats()
					if opts.EnableDFA && (stats.DFAStates+stats.DFAColdStates > opts.Limits.MaxDFAStates ||
						stats.DFABytes > opts.Limits.MaxDFABytes) {
						t.Fatalf("case=%d exceeded the explicit cache budget: %+v", i+1, stats)
					}
					scans++
				}
			})
		}
	}
	if scans != 72846 {
		t.Fatalf("Reset corpus gate did not execute its declared matrix: %d", scans)
	}
	t.Logf("%d exact complete-vector Reset scans; whole/1/7/actual Reader cycled, one transport per original case/configuration", scans)
}
