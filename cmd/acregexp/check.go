package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/yizhibenpao/go-multiregex"
)

var errChecksFailed = errors.New("regression checks failed")

var checkConfigurations = [...]string{"configured", "full-nfa", "filtered-nfa", "filtered-dfa"}
var checkModes = [...]string{"block", "chunk1", "chunk7", "irregular", "reader"}

type checkSuite struct {
	Cases []*checkCase `json:"cases"`
}

type checkCase struct {
	Name        string                    `json:"name"`
	Input       *string                   `json:"input"`
	InputBase64 *string                   `json:"input_base64"`
	Want        *checkExpected            `json:"want"`
	Overrides   map[string]*checkExpected `json:"overrides"`
	data        []byte
}

type checkExpected struct {
	Matches []*checkMatch `json:"matches"`
	Error   string        `json:"error"`
}

type checkMatch struct {
	RuleID *uint32 `json:"rule_id"`
	Start  *int64  `json:"start"`
	End    *int64  `json:"end"`
}

type checkReport struct {
	Case          string `json:"case"`
	Configuration string `json:"configuration"`
	Mode          string `json:"mode"`
	Passed        bool   `json:"passed"`
	Observed      int    `json:"observed"`
	ScanError     string `json:"scan_error,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

func loadSuite(reader io.Reader) (*checkSuite, error) {
	var suite *checkSuite
	if err := decodeDocument(reader, &suite, "suite"); err != nil {
		return nil, err
	}
	if suite == nil || len(suite.Cases) == 0 {
		return nil, fmt.Errorf("suite requires a non-empty cases array")
	}
	keys := make(map[string]bool)
	for _, configuration := range checkConfigurations {
		for _, mode := range checkModes {
			keys[configuration+"/"+mode] = true
		}
	}
	names := make(map[string]bool)
	for i, tc := range suite.Cases {
		if tc == nil || tc.Name == "" || names[tc.Name] {
			return nil, fmt.Errorf("case %d requires a unique non-empty name", i)
		}
		names[tc.Name] = true
		if (tc.Input == nil) == (tc.InputBase64 == nil) {
			return nil, fmt.Errorf("case %q requires exactly one of input or input_base64", tc.Name)
		}
		if tc.Input != nil {
			tc.data = []byte(*tc.Input)
		} else {
			var err error
			tc.data, err = base64.StdEncoding.Strict().DecodeString(*tc.InputBase64)
			if err != nil {
				return nil, fmt.Errorf("case %q input_base64: %w", tc.Name, err)
			}
		}
		if err := validateExpected(tc.Want, len(tc.data)); err != nil {
			return nil, fmt.Errorf("case %q want: %w", tc.Name, err)
		}
		for key, want := range tc.Overrides {
			if !keys[key] {
				return nil, fmt.Errorf("case %q unknown override %q", tc.Name, key)
			}
			if err := validateExpected(want, len(tc.data)); err != nil {
				return nil, fmt.Errorf("case %q override %q: %w", tc.Name, key, err)
			}
		}
	}
	return suite, nil
}

func validateExpected(want *checkExpected, size int) error {
	if want == nil || want.Matches == nil {
		return fmt.Errorf("requires an explicit non-null matches array")
	}
	for i, match := range want.Matches {
		if match == nil || match.RuleID == nil || match.Start == nil || match.End == nil {
			return fmt.Errorf("match %d requires rule_id, start and end", i)
		}
		if *match.Start < 0 || *match.End < *match.Start || *match.End > int64(size) {
			return fmt.Errorf("match %d requires 0 <= start <= end <= input size", i)
		}
	}
	return nil
}

func checkRules(set *ruleSet, configured *acregexp.Program, suite *checkSuite, output io.Writer) error {
	encoder := json.NewEncoder(output)
	failed := false
	for _, configuration := range checkConfigurations {
		program := configured
		var compileErr error
		if configuration != "configured" {
			options := set.options
			options.EnableDFA = configuration == "filtered-dfa"
			options.DisablePrefilter = configuration == "full-nfa"
			program, compileErr = set.compile(options)
		}
		for _, tc := range suite.Cases {
			for _, mode := range checkModes {
				want := tc.Want
				if override, ok := tc.Overrides[configuration+"/"+mode]; ok {
					want = override
				}
				report := checkReport{Case: tc.Name, Configuration: configuration, Mode: mode}
				if compileErr != nil {
					report.Detail = compileErr.Error()
				} else {
					checkInput(program, tc.data, mode, want, &report)
				}
				failed = failed || !report.Passed
				if err := encoder.Encode(report); err != nil {
					return err
				}
			}
		}
	}
	if failed {
		return errChecksFailed
	}
	return nil
}

func checkInput(program *acregexp.Program, data []byte, mode string, want *checkExpected, report *checkReport) {
	scanner := program.NewScanner()
	emit := func(match acregexp.Match) bool {
		index := report.Observed
		report.Observed++
		if index >= len(want.Matches) {
			report.Detail = fmt.Sprintf("unexpected match %d: id=%d [%d,%d)", index, match.RuleID, match.Start, match.End)
			return false
		}
		expected := want.Matches[index]
		if match.RuleID != *expected.RuleID || match.Start != *expected.Start || match.End != *expected.End {
			report.Detail = fmt.Sprintf("match %d: got id=%d [%d,%d), want id=%d [%d,%d)", index,
				match.RuleID, match.Start, match.End, *expected.RuleID, *expected.Start, *expected.End)
			return false
		}
		return true
	}
	var err error
	switch mode {
	case "block":
		err = scanner.ScanBytes(data, true, emit)
	case "reader":
		err = scanner.ScanReader(bytes.NewReader(data), emit)
	default:
		state := uint32(1)
		for offset := 0; ; {
			width := 1
			if mode == "chunk7" {
				width = 7
			} else if mode == "irregular" {
				state = state*1664525 + 1013904223
				width = 1 + int(state%31)
			}
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			err = scanner.ScanBytes(data[offset:end], end == len(data), emit)
			if err != nil || end == len(data) {
				break
			}
			offset = end
		}
	}
	if err != nil {
		report.ScanError = err.Error()
	}
	// A comparison failure stops the callback deliberately. Do not mistake
	// that ErrScanTerminated for the scanner error expected by the corpus.
	if report.Detail != "" {
		return
	}
	if report.Observed != len(want.Matches) {
		report.Detail = fmt.Sprintf("got %d matches, want %d", report.Observed, len(want.Matches))
	} else if report.ScanError != want.Error {
		report.Detail = fmt.Sprintf("got error %q, want %q", report.ScanError, want.Error)
	} else {
		report.Passed = true
	}
}
