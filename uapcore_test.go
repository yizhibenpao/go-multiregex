package acregexp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// The fixture contains every rule and input from the pinned source, not a
// list filtered by which expressions this implementation happens to accept.
const uapCoreSHA256 = "e04deb0da5e41378decbbc1e83d585695824ff98e79188d028b57242f7df360f"

type uapCoreRule struct{ Pattern, Flags string }
type uapCoreCase struct {
	Input string
	Want  []Match
}
type uapCoreGroup struct {
	Name  string
	Rules []uapCoreRule
	Cases []uapCoreCase
}
type uapCoreCorpus struct {
	Commit string
	Files  map[string]string
	Groups []uapCoreGroup
}

func loadUAPCore(t testing.TB) uapCoreCorpus {
	t.Helper()
	b, err := os.ReadFile("testdata/uap-core/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(b)) != uapCoreSHA256 {
		t.Fatal("pinned UAP corpus changed without regenerating its independent reference")
	}
	var c uapCoreCorpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.Commit != "73e7340c3ed8055051607b296bf46ead7aa5f19e" || len(c.Files) != 4 || len(c.Groups) != 3 {
		t.Fatal("source identity or group inventory changed")
	}
	names := []string{"user_agent_parsers", "os_parsers", "device_parsers"}
	rules, cases := []int{433, 204, 633}, []int{1601, 483, 16129}
	caseless, nonASCII := 0, 0
	for i, g := range c.Groups {
		if g.Name != names[i] || len(g.Rules) != rules[i] || len(g.Cases) != cases[i] {
			t.Fatalf("incomplete group %s: rules=%d cases=%d", g.Name, len(g.Rules), len(g.Cases))
		}
		for _, r := range g.Rules {
			if !asciiUAPCore(r.Pattern) || r.Flags != "" && r.Flags != "i" {
				t.Fatal("unaccounted source flag or non-ASCII pattern")
			}
			if r.Flags == "i" {
				caseless++
			}
		}
		for _, sample := range g.Cases {
			if !utf8.ValidString(sample.Input) {
				t.Fatal("source input is not UTF-8")
			}
			if strings.HasSuffix(sample.Input, "\n") {
				t.Fatal("this frozen Go reference does not model PCRE's before-final-LF dollar")
			}
			if !asciiUAPCore(sample.Input) {
				nonASCII++
			}
			for _, m := range sample.Want {
				if m.RuleID == 0 || int(m.RuleID) > len(g.Rules) ||
					m.Start < 0 || m.End < m.Start || m.End > int64(len(sample.Input)) {
					t.Fatal("reference contains an invalid ID or byte interval")
				}
			}
		}
	}
	if caseless != 65 || nonASCII != 3 {
		t.Fatal("source flag/input inventory changed")
	}
	return c
}

func asciiUAPCore(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func uapCoreRules(g uapCoreGroup) []Rule {
	rules := make([]Rule, len(g.Rules))
	for i, r := range g.Rules {
		expr := r.Pattern
		if r.Flags == "i" {
			expr = "(?i:" + expr + ")"
		}
		rules[i] = Rule{ID: uint32(i + 1), Priority: i, Expr: expr}
	}
	return rules
}

// Include the first/last and evenly spaced source positions, plus every
// non-ASCII input. This deterministic smoke set is not the full-corpus gate.
func uapCoreSmoke(g uapCoreGroup) []int {
	var indices []int
	for i := range g.Cases {
		selected := !asciiUAPCore(g.Cases[i].Input)
		for k := 0; k < 16; k++ {
			selected = selected || i == k*(len(g.Cases)-1)/15
		}
		if selected {
			indices = append(indices, i)
		}
	}
	return indices
}

func uapCoreConfigurations() []struct {
	name string
	opts Options
} {
	return []struct {
		name string
		opts Options
	}{
		{"utf8-full-nfa", Options{InputMode: UTF8Mode, DisablePrefilter: true}},
		{"utf8-auto", Options{InputMode: UTF8Mode, EnableWM: true}},
		{"byte-dfa", Options{EnableWM: true, EnableDFA: true,
			Limits: Limits{MaxDFAStates: 32, MaxDFABytes: 128 << 10}}},
		{"byte-budget-fallback", Options{EnableWM: true, EnableDFA: true,
			Limits: Limits{MaxProofStates: 1, MaxACBytes: 1, MaxDFAStates: 1, MaxDFABytes: 1}}},
	}
}

func compileUAPCore(t testing.TB, rules []Rule, opts Options) *Program {
	t.Helper()
	if opts.Limits.MaxACBytes == 1 {
		// Exact literal AC is mandatory, not an optional prefilter. Reserve
		// its measured conservative charge, leaving no optional index space.
		expressions := make([]Expression, len(rules))
		for i, rule := range rules {
			flags := FlagAllowEmpty
			if opts.InputMode == UTF8Mode {
				flags |= FlagUTF8
			}
			expressions[i] = Expression{ID: rule.ID, Pattern: rule.Expr, Flags: flags}
		}
		db, err := Compile(expressions, CompileOptions{Mode: ModeStream})
		if err != nil {
			t.Fatal(err)
		}
		opts.Limits.MaxACBytes = max(1, estimateACBytes(db.ac))
	}
	p, err := CompileSet(rules, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.rules) != len(rules) {
		t.Fatal("corpus rules were dropped")
	}
	if opts.Limits.MaxACBytes > 0 {
		stats := p.NewScanner().Stats()
		if stats.PrefilterActive || stats.GateActive || stats.FirstSetActive {
			t.Fatal("base-only AC budget unexpectedly retained an optional filter")
		}
	}
	return p
}

func scanUAPCore(t testing.TB, p *Program, data []byte, width int) ([]Match, *Scanner) {
	t.Helper()
	if width >= 0 {
		return scanGateChunks(t, p, data, width)
	}
	scanner := p.NewScanner()
	var matches []Match
	err := scanner.ScanReader(bytes.NewReader(data), func(m Match) bool {
		matches = append(matches, m)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return matches, scanner
}

func TestUAPCoreEndOfInputPriority(t *testing.T) {
	for _, tc := range []struct{ name, first, second, input string }{
		{"chrome", `(Chrome)/(\d+)\.(\d+)\.(\d+)\.(\d+) Mobile(?:[ /]|$)`,
			`(Chromium|Chrome)/(\d+)\.(\d+)(?:\.(\d+)|)(?:\.(\d+)|)`, "Chrome/18.0.1025.166 Mobile"},
		{"archos", `(?:ARCHOS|Archos)[ _]?(.{0,200}?)(?: Build|[;/\(\)\-]|$)`,
			`(?i:^arch)`, "Archos 28 Internet Tablet"},
		{"greedy", `a.*$`, `a`, "abc"},
		{"lazy", `a.{0,3}?$`, `a`, "abc"},
		{"alternative", `a.{0,3}?(?:X|$)`, `a`, "abc"},
		{"alternative-Z", `a.{0,3}?(?:X|\Z)`, `a`, "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := []Rule{{ID: 1, Expr: tc.first}, {ID: 2, Priority: 1, Expr: tc.second}}
			ref := append([]Rule(nil), rules...)
			for i := range ref {
				ref[i].Expr = strings.ReplaceAll(ref[i].Expr, `\Z`, `\z`)
			}
			want, err := orderedGoOracle(ref, []byte(tc.input), FindAllNonOverlapping)
			if err != nil {
				t.Fatal(err)
			}
			p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, width := range []int{0, 1, 7, -1} {
				got, _ := scanUAPCore(t, p, []byte(tc.input), width)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("width=%d got=%v want=%v", width, got, want)
				}
			}
		})
	}
}

func TestUAPCoreProtectedEndAssertions(t *testing.T) {
	for _, expr := range []string{`a(?:X|$)`, `a(?:$|X)`, `a(?:[XY]|$)`, `a(?:[XY]|\Z)`} {
		for _, utf8Mode := range []bool{false, true} {
			flags := Flags(0)
			if utf8Mode {
				flags = FlagUTF8
			}
			info, err := AnalyzeExpression(Expression{ID: 1, Pattern: expr, Flags: flags})
			if err != nil || info.MinWidth != 1 || info.MaxWidth != 2 || info.CanMatchEmpty {
				t.Fatalf("zero-width assertion became a consuming class: %s info=%+v err=%v", expr, info, err)
			}
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				db, err := Compile([]Expression{{ID: 1, Pattern: expr, Flags: flags}}, CompileOptions{Mode: mode})
				if err != nil {
					t.Fatal(err)
				}
				for _, input := range []string{"a", "a\n", "aX", "ab"} {
					var got []Match
					handler := func(m Match) error { got = append(got, m); return nil }
					switch mode {
					case ModeBlock:
						err = db.Scan([]byte(input), handler)
					case ModeStream:
						stream, openErr := db.OpenStream()
						if openErr != nil {
							t.Fatal(openErr)
						}
						for _, b := range []byte(input) {
							if err = stream.Scan([]byte{b}, handler); err != nil {
								t.Fatal(err)
							}
						}
						err = stream.Close(handler)
					case ModeVectored:
						err = db.ScanVectored([][]byte{[]byte(input[:1]), nil, []byte(input[1:])}, handler)
					}
					if err != nil {
						t.Fatal(err)
					}
					if input == "ab" {
						if len(got) != 0 {
							t.Fatalf("expr=%s mode=%d input=%q false match=%v", expr, mode, input, got)
						}
					} else {
						end := uint64(1)
						if input == "aX" {
							end = 2
						}
						if len(got) != 1 || got[0].ID != 1 || got[0].From != 0 || got[0].To != end {
							t.Fatalf("expr=%s mode=%d input=%q got=%v want=[0,%d)", expr, mode, input, got, end)
						}
					}
				}
			}
		}
	}
	for _, end := range []string{"$", `\Z`} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<head>a)(?P<tail>X|` + end + `)(b)?`}},
			Options{MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		got := captureResults(t, p, []byte("a\n"))
		want := []Capture{{"", 0, 1}, {"head", 0, 1}, {"tail", 1, 1}, {"", -1, -1}}
		if len(got) != 1 || !reflect.DeepEqual(got[0].Captures, want) {
			t.Fatalf("private %s wrapper changed public captures: got=%v want=%v", end, got, want)
		}
	}
}

func TestUAPCoreSmoke(t *testing.T) {
	c := loadUAPCore(t)
	for _, g := range c.Groups {
		t.Run(g.Name, func(t *testing.T) {
			rules, indices := uapCoreRules(g), uapCoreSmoke(g)
			// Recompute selected complete vectors using Go's independent
			// executor, rather than trusting only the fixture's digest.
			for _, i := range indices {
				want, err := orderedGoOracle(rules, []byte(g.Cases[i].Input), FindAllNonOverlapping)
				if err != nil || !reflect.DeepEqual(want, g.Cases[i].Want) {
					t.Fatalf("independent reference case=%d got=%v want=%v err=%v", i+1, want, g.Cases[i].Want, err)
				}
			}
			for _, cfg := range uapCoreConfigurations() {
				for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
					t.Run(fmt.Sprintf("%s/mode=%d", cfg.name, mode), func(t *testing.T) {
						opts := cfg.opts
						opts.MatchMode = mode
						p := compileUAPCore(t, rules, opts)
						for _, i := range indices {
							sample := g.Cases[i]
							if opts.InputMode == ByteMode && !asciiUAPCore(sample.Input) {
								continue // UTF-8 configurations cover these three original inputs.
							}
							want := sample.Want
							if mode == FindAny && len(want) > 1 {
								want = want[:1]
							}
							for _, width := range []int{0, 1, 7, -1} {
								got, _ := scanUAPCore(t, p, []byte(sample.Input), width)
								if !reflect.DeepEqual(got, want) {
									t.Fatalf("case=%d width=%d got=%v want=%v", i+1, width, got, want)
								}
							}
						}
					})
				}
			}
		})
	}
}

func TestUAPCoreFullCorpus(t *testing.T) {
	if os.Getenv("ACREGEXP_UAP_FULL") != "1" {
		t.Skip("set ACREGEXP_UAP_FULL=1 for all 18,213 original inputs and four configurations")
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
				for i, sample := range g.Cases {
					if opts.InputMode == ByteMode && !asciiUAPCore(sample.Input) {
						continue
					}
					got, scanner := scanUAPCore(t, p, []byte(sample.Input), 0)
					if !reflect.DeepEqual(got, sample.Want) {
						t.Fatalf("case=%d got=%v want=%v", i+1, got, sample.Want)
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
		t.Fatalf("full gate did not execute its declared matrix: %d", scans)
	}
	t.Logf("all 1270 source rules retained; 18213 original cases; %d exact complete-vector scans", scans)
}

func FuzzUAPCoreInputDifferential(f *testing.F) {
	c := loadUAPCore(f)
	allRules := make([][]Rule, len(c.Groups))
	for i, g := range c.Groups {
		allRules[i] = uapCoreRules(g)
	}
	f.Add(uint8(0), uint16(0), []byte("!"), uint8(1))
	f.Add(uint8(1), uint16(482), []byte("\x00\n"), uint8(7))
	f.Add(uint8(2), uint16(4043), []byte("界"), uint8(64))
	f.Add(uint8(2), uint16(9746), []byte{255}, uint8(2))
	f.Fuzz(func(t *testing.T, group uint8, sample uint16, input []byte, width uint8) {
		if len(input) > 256 {
			t.Skip()
		}
		g := c.Groups[int(group)%len(c.Groups)]
		record := g.Cases[int(sample)%len(g.Cases)]
		seed := 0
		if len(record.Want) != 0 {
			seed = int(record.Want[0].RuleID) - 1
		}
		all := allRules[int(group)%len(c.Groups)]
		var rules []Rule
		for i := 0; i < 4; i++ {
			rules = append(rules, all[(seed+i)%len(all)])
		}
		data := append(append([]byte(record.Input), '\n'), input...)
		opts := Options{InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
			EnableWM: true, EnableDFA: true, Limits: Limits{MaxDFAStates: 1 + int(width%16), MaxDFABytes: 32 << 10}}
		if !utf8.Valid(data) {
			p := compileUAPCore(t, rules, opts)
			if err := p.NewScanner().ScanBytes(data, true, nil); err == nil || !strings.Contains(err.Error(), "UTF-8") {
				t.Fatalf("real-rule filtering hid invalid UTF-8: %v", err)
			}
			return
		}
		if asciiUAPCore(string(data)) {
			opts.InputMode = ByteMode
		}
		if width&64 != 0 {
			opts.Limits.MaxACBytes, opts.Limits.MaxProofStates = 1, 1
		}
		var want []Match
		goComparable := data[len(data)-1] != '\n'
		if goComparable {
			var err error
			want, err = orderedGoOracle(rules, data, opts.MatchMode)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, off := range []bool{true, false} {
			opts.DisablePrefilter = off
			p := compileUAPCore(t, rules, opts)
			got, _ := scanUAPCore(t, p, data, int(width%17)-1)
			if off && !goComparable {
				// Preserve raw final LF. Go's strict dollar is not an
				// independent oracle for PCRE's before-final-LF behavior.
				want = got
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("group=%s case=%d off=%t width=%d got=%v want=%v", g.Name, sample, off, width, got, want)
			}
		}
	})
}

func BenchmarkUAPCoreColdScan(b *testing.B) {
	c := loadUAPCore(b)
	for _, g := range c.Groups {
		// Sixteen evenly spaced, unmodified original inputs per operation.
		var samples []uapCoreCase
		inputBytes := 0
		for i := 0; i < 16; i++ {
			sample := g.Cases[i*(len(g.Cases)-1)/15]
			if !asciiUAPCore(sample.Input) {
				b.Fatal("defined byte benchmark input is not ASCII")
			}
			samples = append(samples, sample)
			inputBytes += len(sample.Input)
		}
		for _, cfg := range uapCoreConfigurations() {
			b.Run(g.Name+"/"+cfg.name, func(b *testing.B) {
				opts := cfg.opts
				opts.MatchMode = FindAllNonOverlapping
				p := compileUAPCore(b, uapCoreRules(g), opts)
				for _, sample := range samples {
					got, _ := scanGateChunks(b, p, []byte(sample.Input), 0)
					if !reflect.DeepEqual(got, sample.Want) {
						b.Fatal("benchmark corpus vectors differ")
					}
				}
				matches := 0
				for _, sample := range samples {
					matches += len(sample.Want)
				}
				b.SetBytes(int64(inputBytes))
				b.ReportAllocs()
				b.ResetTimer()
				for n := 0; n < b.N; n++ {
					got := 0
					for _, sample := range samples {
						err := p.NewScanner().ScanBytes([]byte(sample.Input), true, func(Match) bool { got++; return true })
						if err != nil {
							b.Fatal(err)
						}
					}
					if got != matches {
						b.Fatal("timed scan did not perform its matching work")
					}
				}
			})
		}
	}
}

func BenchmarkUAPCoreCompile(b *testing.B) {
	c := loadUAPCore(b)
	for _, g := range c.Groups {
		b.Run(g.Name, func(b *testing.B) {
			rules := uapCoreRules(g)
			opts := Options{InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping, EnableWM: true}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p, err := CompileSet(rules, opts)
				if err != nil || len(p.rules) != len(rules) {
					b.Fatalf("compile failed or dropped corpus rules: %v", err)
				}
			}
		})
	}
}
