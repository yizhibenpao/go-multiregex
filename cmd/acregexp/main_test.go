package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yizhibenpao/go-multiregex"
)

const testRules = `{"rules":[{"ID":1,"Name":"number","Expr":"foo[0-9]+"},{"ID":2,"Expr":"bar","Priority":1}]}`

func rulesFile(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func decodeMatches(t *testing.T, data []byte) []commandMatch {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	var matches []commandMatch
	for {
		var match commandMatch
		err := decoder.Decode(&match)
		if err == io.EOF {
			return matches
		}
		if err != nil {
			t.Fatalf("invalid JSON Lines %q: %v", data, err)
		}
		matches = append(matches, match)
	}
}

func TestCommandInputAndDefaults(t *testing.T) {
	path := rulesFile(t, testRules)
	inputPath := filepath.Join(t.TempDir(), "input.bin")
	if err := os.WriteFile(inputPath, []byte("foo12 bar foo3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, inputArgs := range [][]string{nil, {"-"}, {inputPath}} {
		var out, diagnostic bytes.Buffer
		args := append([]string{"-rules", path}, inputArgs...)
		code := run(args, strings.NewReader("foo12 bar foo3\n"), &out, &diagnostic)
		want := []commandMatch{{RuleID: 1, Start: 0, End: 5}, {RuleID: 2, Start: 6, End: 9}, {RuleID: 1, Start: 10, End: 14}}
		if code != 0 || diagnostic.Len() != 0 || !reflect.DeepEqual(decodeMatches(t, out.Bytes()), want) {
			t.Fatalf("args=%v code=%d out=%s stderr=%s", args, code, out.String(), diagnostic.String())
		}
	}
	var out, diagnostic bytes.Buffer
	if code := run([]string{"-rules", path}, strings.NewReader("none"), &out, &diagnostic); code != 0 || out.Len() != 0 {
		t.Fatalf("no matches is not a scan failure: code=%d out=%s stderr=%s", code, out.String(), diagnostic.String())
	}
}

func TestCommandOptionsAndExplain(t *testing.T) {
	for _, tc := range []struct {
		config, input string
		want          []commandMatch
	}{
		{`{"rules":[{"ID":1,"Expr":"a+"}],"options":{"MatchMode":0,"EnableDFA":true}}`, "a a",
			[]commandMatch{{RuleID: 1, Start: 0, End: 1}}},
		{`{"rules":[{"ID":1,"Expr":"."}],"options":{"InputMode":1}}`, "é",
			[]commandMatch{{RuleID: 1, Start: 0, End: 2}}},
		{`{"rules":[{"ID":1,"Expr":"."}],"options":{"InputMode":0}}`, "é",
			[]commandMatch{{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 1, End: 2}}},
		{`{"rules":[{"ID":1,"Expr":"a\\Kb"}]}`, "ab",
			[]commandMatch{{RuleID: 1, Start: 1, End: 2}}},
	} {
		var out, diagnostic bytes.Buffer
		code := run([]string{"-rules", rulesFile(t, tc.config)}, strings.NewReader(tc.input), &out, &diagnostic)
		if code != 0 || !reflect.DeepEqual(decodeMatches(t, out.Bytes()), tc.want) {
			t.Fatalf("config=%s code=%d out=%s stderr=%s", tc.config, code, out.String(), diagnostic.String())
		}
	}
	var out, diagnostic bytes.Buffer
	code := run([]string{"-rules", rulesFile(t, testRules), "-explain"}, commandReaderFunc(func([]byte) (int, error) {
		t.Fatal("Explain read standard input")
		return 0, nil
	}), &out, &diagnostic)
	var analyses []acregexp.RuleAnalysis
	if err := json.Unmarshal(out.Bytes(), &analyses); err != nil {
		t.Fatal(err)
	}
	if code != 0 || len(analyses) != 2 || analyses[0].ID != 1 || analyses[0].Name != "number" {
		t.Fatalf("Explain lost rule metadata: code=%d analyses=%v stderr=%s", code, analyses, diagnostic.String())
	}
}

func TestCommandUsageAndFailures(t *testing.T) {
	valid := rulesFile(t, testRules)
	missing := filepath.Join(t.TempDir(), "absent")
	for _, tc := range []struct {
		name string
		args []string
		code int
		text string
	}{
		{"help", []string{"-help"}, 0, "Usage:"},
		{"unknown-flag", []string{"-unknown"}, 2, "flag provided but not defined"},
		{"missing-rules", nil, 2, "-rules"},
		{"extra-files", []string{"-rules", valid, "one", "two"}, 2, "one input"},
		{"explain-with-file", []string{"-rules", valid, "-explain", "input"}, 2, "-explain"},
		{"missing-config", []string{"-rules", missing}, 2, "rules"},
		{"missing-input", []string{"-rules", valid, missing}, 1, "input"},
		{"bad-regex", []string{"-rules", rulesFile(t, `{"rules":[{"ID":9,"Expr":"["}]}`)}, 2, "9"},
		{"duplicate-id", []string{"-rules", rulesFile(t, `{"rules":[{"ID":1,"Expr":"a"},{"ID":1,"Expr":"b"}]}`)}, 2, "duplicate"},
		{"bad-mode", []string{"-rules", rulesFile(t, `{"rules":[{"Expr":"a"}],"options":{"InputMode":3}}`)}, 2, "input mode"},
		{"negative-budget", []string{"-rules", rulesFile(t, `{"rules":[{"Expr":"a"}],"options":{"Limits":{"MaxBufferedBytes":-1}}}`)}, 2, "MaxBufferedBytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			code := run(tc.args, strings.NewReader("foo"), &out, &diagnostic)
			if code != tc.code || out.Len() != 0 || !strings.Contains(diagnostic.String(), tc.text) {
				t.Fatalf("code=%d want=%d out=%q stderr=%q", code, tc.code, out.String(), diagnostic.String())
			}
		})
	}
}

func TestLoadProgramMalformedAndSize(t *testing.T) {
	for _, data := range []string{
		``, `null`, `[]`, `{}`, `{"rules":[]}`, `{"rules":[null]}`,
		`{"rules":[{"Expr":"a","Typo":1}]}`, `{"unknown":1,"rules":[{"Expr":"a"}]}`,
		`{"rules":[{"Expr":"a"}],"options":{"Typo":1}}`,
		`{"rules":[{"Expr":"a"}],"options":{"Limits":{"Typo":1}}}`,
		`{"rules":[{"ID":-1,"Expr":"a"}]}`, `{"rules":[{"ID":4294967296,"Expr":"a"}]}`,
		`{"rules":[{"Expr":"a"}]}{}`, `{"rules":[{"Expr":"a"}]}garbage`,
		"\xef\xbb\xbf" + testRules,
	} {
		if _, err := loadProgram(strings.NewReader(data)); err == nil {
			t.Fatalf("accepted malformed rules %q", data)
		}
	}
	if _, err := loadProgram(bytes.NewReader(bytes.Repeat([]byte(" "), maxRulesBytes+1))); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("oversized configuration was not bounded: %v", err)
	}
	if _, err := loadProgram(commandReaderFunc(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF })); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("config read error hidden: %v", err)
	}
}

func TestLoadProgramPreservesExpressionIntent(t *testing.T) {
	for name, data := range map[string]string{
		"missing":      `{"rules":[{"ID":1}]}`,
		"null":         `{"rules":[{"ID":1,"Expr":null}]}`,
		"invalid-utf8": "{\"rules\":[{\"ID\":1,\"Expr\":\"\xff\"}]}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadProgram(strings.NewReader(data)); err == nil {
				t.Fatalf("configuration silently changed expression intent: %q", data)
			}
		})
	}
	p, err := loadProgram(strings.NewReader(`{"rules":[{"ID":1,"Expr":""}]}`))
	if err != nil {
		t.Fatalf("explicit empty regex must remain supported: %v", err)
	}
	var out bytes.Buffer
	if err := scanInput(p, strings.NewReader(""), &out); err != nil ||
		!reflect.DeepEqual(decodeMatches(t, out.Bytes()), []commandMatch{{RuleID: 1, Start: 0, End: 0}}) {
		t.Fatalf("explicit empty regex changed: err=%v out=%s", err, out.String())
	}
}

type commandReaderFunc func([]byte) (int, error)

func (f commandReaderFunc) Read(p []byte) (int, error) { return f(p) }

type failingCommandWriter struct{}

func (failingCommandWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCommandReadWriteErrorsAndStreaming(t *testing.T) {
	path := rulesFile(t, `{"rules":[{"ID":1,"Expr":"a+"}]}`)
	var out, diagnostic bytes.Buffer
	reads := 0
	reader := commandReaderFunc(func(p []byte) (int, error) {
		reads++
		return copy(p, "ab"), io.ErrUnexpectedEOF
	})
	code := run([]string{"-rules", path}, reader, &out, &diagnostic)
	if code != 1 || reads != 1 || !strings.Contains(diagnostic.String(), "unexpected EOF") ||
		!reflect.DeepEqual(decodeMatches(t, out.Bytes()), []commandMatch{{RuleID: 1, Start: 0, End: 1}}) {
		t.Fatalf("data/error prefix lost: code=%d reads=%d out=%s stderr=%s", code, reads, out.String(), diagnostic.String())
	}
	diagnostic.Reset()
	code = run([]string{"-rules", path}, reader, failingCommandWriter{}, &diagnostic)
	if code != 1 || !strings.Contains(diagnostic.String(), "unexpected EOF") || !strings.Contains(diagnostic.String(), "closed pipe") {
		t.Fatalf("simultaneous scan/flush errors hidden: code=%d stderr=%s", code, diagnostic.String())
	}
	diagnostic.Reset()
	reads = 0
	code = run([]string{"-rules", path}, commandReaderFunc(func(p []byte) (int, error) {
		reads++
		if reads != 1 {
			return 0, errors.New("unexpected second read")
		}
		if len(p) > 32768 {
			t.Fatal("input buffer grew with source length")
		}
		return copy(p, strings.Repeat("ab", 2000)), nil
	}), failingCommandWriter{}, &diagnostic)
	if code != 1 || reads != 1 || !strings.Contains(diagnostic.String(), "closed pipe") || strings.Contains(diagnostic.String(), "terminated") {
		t.Fatalf("write failure did not stop streaming: code=%d reads=%d stderr=%s", code, reads, diagnostic.String())
	}
	diagnostic.Reset()
	reads = 0
	code = run([]string{"-rules", path}, commandReaderFunc(func([]byte) (int, error) {
		reads++
		if reads > 101 {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, nil
	}), &out, &diagnostic)
	if code != 1 || reads != 100 || !strings.Contains(diagnostic.String(), io.ErrNoProgress.Error()) {
		t.Fatalf("idle reader not bounded: code=%d reads=%d stderr=%s", code, reads, diagnostic.String())
	}
	diagnostic.Reset()
	code = run([]string{"-rules", path}, strings.NewReader("ab"), failingCommandWriter{}, &diagnostic)
	if code != 1 || !strings.Contains(diagnostic.String(), "closed pipe") {
		t.Fatalf("final output flush error hidden: code=%d stderr=%s", code, diagnostic.String())
	}
	diagnostic.Reset()
	code = run([]string{"-rules", path, "-explain"}, nil, failingCommandWriter{}, &diagnostic)
	if code != 1 || !strings.Contains(diagnostic.String(), "closed pipe") {
		t.Fatalf("Explain output error hidden: code=%d stderr=%s", code, diagnostic.String())
	}
	diagnostic.Reset()
	utfRules := rulesFile(t, `{"rules":[{"ID":1,"Expr":"."}],"options":{"InputMode":1}}`)
	code = run([]string{"-rules", utfRules}, bytes.NewReader([]byte{0xff}), &out, &diagnostic)
	if code != 1 || diagnostic.Len() == 0 {
		t.Fatalf("invalid UTF-8 accepted: code=%d stderr=%s", code, diagnostic.String())
	}
	diagnostic.Reset()
	limited := rulesFile(t, `{"rules":[{"Expr":"a.*z|a"}],"options":{"Limits":{"MaxBufferedBytes":1}}}`)
	code = run([]string{"-rules", limited}, strings.NewReader("aaaa"), &out, &diagnostic)
	if code != 1 || !strings.Contains(diagnostic.String(), "resource limit") {
		t.Fatalf("resource limit ignored: code=%d stderr=%s", code, diagnostic.String())
	}
}

func FuzzLoadProgram(f *testing.F) {
	f.Add([]byte(testRules), []byte("foo12 bar"))
	f.Add([]byte(`{"rules":[null]}`), []byte{})
	f.Add([]byte(`{"rules":[{"Expr":"(*UTF8)."}]}`), []byte{0xff})
	f.Fuzz(func(t *testing.T, raw, data []byte) {
		if len(raw) > 2048 || len(data) > 512 {
			return
		}
		// Bound the fuzz workload without rewriting the caller's options or
		// regex. Large explicitly requested budgets need separate stress runs.
		var config commandConfig
		if json.Unmarshal(raw, &config) == nil {
			limits := reflect.ValueOf(config.Options.Limits)
			for i := 0; i < limits.NumField(); i++ {
				if limits.Field(i).Int() > 65536 {
					return
				}
			}
			size := 0
			for _, rule := range config.Rules {
				if rule != nil && rule.Expr != nil {
					size += len(*rule.Expr)
				}
			}
			if len(config.Rules) > 8 || size > 128 {
				return
			}
		}
		p, err := loadProgram(bytes.NewReader(raw))
		if err != nil {
			return
		}
		var want []commandMatch
		wantErr := p.NewScanner().ScanReader(bytes.NewReader(data), func(m acregexp.Match) bool {
			want = append(want, commandMatch{RuleID: m.RuleID, Start: m.Start, End: m.End})
			return true
		})
		var out bytes.Buffer
		err = scanInput(p, bytes.NewReader(data), &out)
		if (err == nil) != (wantErr == nil) || err != nil && wantErr != nil && err.Error() != wantErr.Error() ||
			!reflect.DeepEqual(decodeMatches(t, out.Bytes()), want) {
			t.Fatalf("CLI differs from library: err=%v/%v output=%s want=%v", err, wantErr, out.String(), want)
		}
	})
}
