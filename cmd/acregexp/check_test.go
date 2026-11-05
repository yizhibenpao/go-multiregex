package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/yizhibenpao/go-multiregex"
)

func TestCommandCheckExample(t *testing.T) {
	rules := rulesFile(t, testRules)
	suite := rulesFile(t, `{"cases":[{"name":"example","input":"foo12 bar foo3","want":{"matches":[{"rule_id":1,"start":0,"end":5},{"rule_id":2,"start":6,"end":9},{"rule_id":1,"start":10,"end":14}]}}]}`)
	var out, diagnostic bytes.Buffer
	code := run([]string{"-rules", rules, "-check", suite}, strings.NewReader("unused"), &out, &diagnostic)
	if code != 0 || diagnostic.Len() != 0 || bytes.Count(out.Bytes(), []byte(`"passed":true`)) != 20 {
		t.Fatalf("code=%d out=%s stderr=%s", code, &out, &diagnostic)
	}
}

func encodedSuite(t testing.TB, data []byte, matches []commandMatch, scanError string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"cases": []any{map[string]any{
		"name": "case", "input_base64": base64.StdEncoding.EncodeToString(data),
		"want": map[string]any{"matches": matches, "error": scanError},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func checkedReports(t testing.TB, rules, corpus string) ([]checkReport, error) {
	t.Helper()
	set, err := loadRuleSet(strings.NewReader(rules))
	if err != nil {
		t.Fatal(err)
	}
	program, err := set.compile(set.options)
	if err != nil {
		t.Fatal(err)
	}
	suite, err := loadSuite(strings.NewReader(corpus))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	checkErr := checkRules(set, program, suite, &out)
	var reports []checkReport
	decoder := json.NewDecoder(&out)
	for {
		var report checkReport
		if err := decoder.Decode(&report); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, report)
	}
	if len(reports) != len(suite.Cases)*20 {
		t.Fatalf("incomplete matrix: %d reports", len(reports))
	}
	return reports, checkErr
}

func TestCheckMatrixSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, rules string
		data        []byte
		want        []commandMatch
	}{
		{"empty-input", `{"rules":[{"ID":1,"Expr":""}]}`, nil, []commandMatch{{1, 0, 0}}},
		{"no-match", testRules, []byte("none"), []commandMatch{}},
		{"utf8", `{"rules":[{"ID":1,"Expr":"."}],"options":{"InputMode":1}}`, []byte("é中"), []commandMatch{{1, 0, 2}, {1, 2, 5}}},
		{"binary", `{"rules":[{"ID":1,"Expr":"."}]}`, []byte{0, 255}, []commandMatch{{1, 0, 1}, {1, 1, 2}}},
		{"reset", `{"rules":[{"ID":1,"Expr":"a\\Kb"}]}`, []byte("ab"), []commandMatch{{1, 1, 2}}},
		{"priority", `{"rules":[{"ID":1,"Expr":"a","Priority":1},{"ID":2,"Expr":"a"}]}`, []byte("a"), []commandMatch{{2, 0, 1}}},
		{"find-any", `{"rules":[{"ID":1,"Expr":"a+"}],"options":{"MatchMode":0}}`, []byte("a a"), []commandMatch{{1, 0, 1}}},
		{"reader-boundary", `{"rules":[{"ID":1,"Expr":"abcdef"}]}`, []byte(strings.Repeat("!", 32765) + "abcdef"), []commandMatch{{1, 32765, 32771}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reports, err := checkedReports(t, tc.rules, encodedSuite(t, tc.data, tc.want, ""))
			if err != nil {
				t.Fatalf("%v: %+v", err, reports)
			}
			seen := map[string]bool{}
			for _, report := range reports {
				key := report.Configuration + "/" + report.Mode
				if !report.Passed || report.Observed != len(tc.want) || seen[key] {
					t.Fatalf("bad report: %+v", report)
				}
				seen[key] = true
			}
		})
	}
}

func TestCheckRejectsIncorrectOracles(t *testing.T) {
	for _, want := range []string{
		`{"matches":[]}`, // unexpected actual match
		`{"matches":[{"rule_id":1,"start":0,"end":1},{"rule_id":1,"start":1,"end":1}]}`, // missing actual
		`{"matches":[{"rule_id":2,"start":0,"end":1}]}`,
		`{"matches":[{"rule_id":1,"start":1,"end":1}]}`,
		`{"matches":[{"rule_id":1,"start":0,"end":0}]}`,
		`{"matches":[{"rule_id":1,"start":0,"end":1}],"error":"unexpected error"}`,
	} {
		reports, err := checkedReports(t, `{"rules":[{"ID":1,"Expr":"a"}]}`,
			`{"cases":[{"name":"bad","input":"a","want":`+want+`}]}`)
		if !errors.Is(err, errChecksFailed) {
			t.Fatalf("accepted bad oracle %s: %v", want, err)
		}
		for _, report := range reports {
			if report.Passed || report.Detail == "" {
				t.Fatalf("false pass: %+v", report)
			}
		}
	}
	reports, err := checkedReports(t, testRules, `{"cases":[{"name":"order","input":"foo1 bar","want":{"matches":[{"rule_id":2,"start":5,"end":8},{"rule_id":1,"start":0,"end":4}]}}]}`)
	if err == nil || reports[0].Passed {
		t.Fatal("accepted reordered callbacks")
	}
}

func TestCheckExpectedErrorAndOverrides(t *testing.T) {
	const invalid = "acregexp: invalid UTF-8 input at byte offset 2"
	want := map[string]any{"matches": []commandMatch{}, "error": invalid}
	overrides := map[string]any{}
	for _, configuration := range checkConfigurations {
		overrides[configuration+"/chunk1"] = map[string]any{"matches": []commandMatch{{1, 0, 1}}, "error": invalid}
	}
	raw, err := json.Marshal(map[string]any{"cases": []any{map[string]any{
		"name": "late-error", "input_base64": base64.StdEncoding.EncodeToString([]byte{'a', 'X', 255}),
		"want": want, "overrides": overrides,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	rules := `{"rules":[{"ID":1,"Expr":"a"}],"options":{"InputMode":1}}`
	reports, err := checkedReports(t, rules, string(raw))
	if err != nil {
		t.Fatalf("%v: %+v", err, reports)
	}
	// This is not a universally chunk-invariant error prefix. Omitting the
	// explicit overrides must be detected, rather than silently normalizing it.
	reports, err = checkedReports(t, rules, encodedSuite(t, []byte{'a', 'X', 255}, []commandMatch{}, invalid))
	if err == nil {
		t.Fatalf("error prefix difference hidden: %+v", reports)
	}
	reports, err = checkedReports(t,
		`{"rules":[{"ID":1,"Expr":"a+"}],"options":{"Limits":{"MaxBufferedBytes":1}}}`,
		encodedSuite(t, []byte("aaa"), []commandMatch{}, "acregexp: runtime resource limit exceeded: ordered replay buffer exceeds MaxBufferedBytes=1"))
	if err != nil {
		t.Fatalf("expected resource error: %v %+v", err, reports)
	}
}

func TestLoadSuiteRejectsMalformed(t *testing.T) {
	validCase := `{"name":"a","input":"","want":{"matches":[]}}`
	for _, raw := range []string{
		``, `null`, `[]`, `{}`, `{"cases":[]}`, `{"cases":null}`, `{"cases":[null]}`,
		`{"cases":[` + validCase + `,` + validCase + `]}`,
		`{"cases":[{"input":"","want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","input":null,"want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","input":"","input_base64":"","want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","input_base64":"!","want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","input_base64":"/x==","want":{"matches":[]}}]}`,
		`{"cases":[{"name":"a","input":""}]}`,
		`{"cases":[{"name":"a","input":"","want":null}]}`,
		`{"cases":[{"name":"a","input":"","want":{}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":null}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[null]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":0,"start":null,"end":0}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":0,"start":-1,"end":0}]}}]}`,
		`{"cases":[{"name":"a","input":"x","want":{"matches":[{"rule_id":0,"start":1,"end":0}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":0,"start":0,"end":1}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":4294967296,"start":0,"end":0}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":0,"start":0,"end":9223372036854775808}]}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[]},"overrides":{"unknown/block":{"matches":[]}}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[]},"overrides":{"configured/block":null}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[]},"typo":1}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[],"typo":1}}]}`,
		`{"cases":[{"name":"a","input":"","want":{"matches":[{"rule_id":0,"start":0,"end":0,"typo":1}]}}]}`,
		`{"cases":[` + validCase + `]}{}`,
		`{"cases":[` + validCase + `]}x`,
		"\xef\xbb\xbf" + `{"cases":[` + validCase + `]}`,
		`{"cases":[{"name":"a","input":"` + string([]byte{255}) + `","want":{"matches":[]}}]}`,
	} {
		if _, err := loadSuite(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted malformed suite %q", raw)
		}
	}
	if _, err := loadSuite(bytes.NewReader(bytes.Repeat([]byte(" "), maxRulesBytes+1))); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("suite size not bounded: %v", err)
	}
	if _, err := loadSuite(commandReaderFunc(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF })); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("suite read error hidden: %v", err)
	}
}

func TestCommandCheckExitAndIO(t *testing.T) {
	rules := rulesFile(t, testRules)
	valid := rulesFile(t, encodedSuite(t, []byte("none"), []commandMatch{}, ""))
	invalid := rulesFile(t, `{}`)
	wrong := rulesFile(t, encodedSuite(t, []byte("bar"), []commandMatch{}, ""))
	for _, tc := range []struct {
		args []string
		code int
		rows int
	}{
		{[]string{"-rules", rules, "-check", valid}, 0, 20},
		{[]string{"-rules", rules, "-check", wrong}, 1, 20},
		{[]string{"-rules", rules, "-check", invalid}, 2, 0},
		{[]string{"-rules", rules, "-check", valid + ".absent"}, 2, 0},
		{[]string{"-rules", rules, "-check", valid, "-explain"}, 2, 0},
		{[]string{"-rules", rules, "-check", valid, "-"}, 2, 0},
		{[]string{"-rules", rulesFile(t, `{"rules":[{"Expr":"["}]}`), "-check", valid}, 2, 0},
	} {
		var out, diagnostic bytes.Buffer
		code := run(tc.args, commandReaderFunc(func([]byte) (int, error) {
			t.Fatal("check read stdin")
			return 0, nil
		}), &out, &diagnostic)
		if code != tc.code || bytes.Count(out.Bytes(), []byte("\n")) != tc.rows || code != 0 && diagnostic.Len() == 0 {
			t.Fatalf("args=%v code=%d out=%s stderr=%s", tc.args, code, &out, &diagnostic)
		}
	}
	var diagnostic bytes.Buffer
	if code := run([]string{"-rules", rules, "-check", valid}, nil, failingCommandWriter{}, &diagnostic); code != 1 || !strings.Contains(diagnostic.String(), io.ErrClosedPipe.Error()) {
		t.Fatalf("flush failure: code=%d stderr=%s", code, &diagnostic)
	}
	set, _ := loadRuleSet(strings.NewReader(testRules))
	program, _ := set.compile(set.options)
	suite, _ := loadSuite(strings.NewReader(encodedSuite(t, []byte("none"), []commandMatch{}, "")))
	if err := checkRules(set, program, suite, failingCommandWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("direct output failure: %v", err)
	}
	// A comparison variant that cannot compile is a failed regression, never
	// an expected runtime error or an omitted matrix row.
	set.rules[0].Expr = "["
	var out bytes.Buffer
	if err := checkRules(set, program, suite, &out); !errors.Is(err, errChecksFailed) || bytes.Count(out.Bytes(), []byte(`"passed":false`)) != 15 {
		t.Fatalf("variant compile failure hidden: err=%v out=%s", err, &out)
	}
}

func FuzzLoadSuite(f *testing.F) {
	f.Add([]byte(`{"cases":[{"name":"empty","input":"","want":{"matches":[]}}]}`), []byte("aa!b"))
	f.Add([]byte(`{"cases":[null]}`), []byte{255, 0, 7})
	f.Add([]byte(`null`), []byte{})
	reference := regexp.MustCompile(`a+|b`)
	f.Fuzz(func(t *testing.T, raw, data []byte) {
		if len(raw) > 2048 || len(data) > 80 {
			t.Skip()
		}
		// Exercise the strict decoder on original bytes. Keep runtime work
		// bounded in this harness, not by weakening production validation.
		suite, err := loadSuite(bytes.NewReader(raw))
		if err == nil && len(suite.Cases) <= 4 {
			bounded := true
			for _, tc := range suite.Cases {
				bounded = bounded && len(tc.data) <= 128 && len(tc.Want.Matches) <= 64
				for _, override := range tc.Overrides {
					bounded = bounded && len(override.Matches) <= 64
				}
			}
			if bounded {
				set := &ruleSet{rules: []acregexp.Rule{{ID: 1, Expr: `a+|b`}}, options: acregexp.Options{MatchMode: acregexp.FindAllNonOverlapping}}
				program, compileErr := set.compile(set.options)
				if compileErr != nil {
					t.Fatal(compileErr)
				}
				if err := checkRules(set, program, suite, io.Discard); err != nil && !errors.Is(err, errChecksFailed) {
					t.Fatal(err)
				}
			}
		}
		// Independently compute an ASCII oracle with Go regexp; normalize a
		// copy only, never mutate the fuzzer's original input.
		ascii := make([]byte, len(data))
		for i, b := range data {
			ascii[i] = "ab!"[b%3]
		}
		want := []commandMatch{}
		for _, loc := range reference.FindAllIndex(ascii, -1) {
			want = append(want, commandMatch{1, int64(loc[0]), int64(loc[1])})
		}
		reports, checkErr := checkedReports(t, `{"rules":[{"ID":1,"Expr":"a+|b"}]}`, encodedSuite(t, ascii, want, ""))
		if checkErr != nil {
			t.Fatalf("Go regexp oracle mismatch for %q: %v %+v", ascii, checkErr, reports)
		}
	})
}
