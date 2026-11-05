// Command acregexp scans, checks or benchmarks a JSON rule set.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/yizhibenpao/go-multiregex"
)

const maxRulesBytes = 16 << 20

type commandConfig struct {
	Rules   []*commandRule   `json:"rules"`
	Options acregexp.Options `json:"options"`
}

type commandRule struct {
	ID       uint32
	Name     string
	Expr     *string
	Flags    acregexp.Flags
	Priority int
}

type commandMatch struct {
	RuleID uint32 `json:"rule_id"`
	Start  int64  `json:"start"`
	End    int64  `json:"end"`
}

type ruleSet struct {
	rules   []acregexp.Rule
	options acregexp.Options
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// run keeps exit codes and output handling testable without replacing process
// globals. Configuration/usage errors are 2; scan/output errors are 1.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("acregexp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	rulesPath := flags.String("rules", "", "JSON rule-set file (maximum 16 MiB)")
	explain := flags.Bool("explain", false, "print compiled rule analyses instead of scanning")
	checkPath := flags.String("check", "", "JSON regression suite; compare configurations and input chunkings")
	iterations := flags.Int("bench", 0, "benchmark samples (1..1000000); read at most 64 MiB of input")
	stream := flags.Bool("bench-stream", false, "benchmark a continuous stream after four warmup chunks; requires -bench")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: acregexp -rules FILE [-explain | -check SUITE | -bench N [-bench-stream]] [INPUT|-]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	benchmark := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "bench" {
			benchmark = true
		}
	})
	actions := 0
	for _, enabled := range []bool{*explain, *checkPath != "", benchmark} {
		if enabled {
			actions++
		}
	}
	if *rulesPath == "" || flags.NArg() > 1 || (*explain || *checkPath != "") && flags.NArg() != 0 ||
		actions > 1 || *stream && !benchmark || benchmark && (*iterations < 1 || *iterations > maxBenchmarkIterations) {
		fmt.Fprintln(stderr, "acregexp: -rules is required; at most one input; -explain/-check/-bench are exclusive; -explain/-check accept no input; -bench needs 1..1000000 iterations; -bench-stream requires -bench")
		flags.Usage()
		return 2
	}
	file, err := os.Open(*rulesPath)
	if err != nil {
		fmt.Fprintln(stderr, "acregexp: open rules:", err)
		return 2
	}
	set, err := loadRuleSet(file)
	file.Close()
	var program *acregexp.Program
	if err == nil {
		program, err = set.compile(set.options)
	}
	if err != nil {
		fmt.Fprintln(stderr, "acregexp: rules:", err)
		return 2
	}
	if *stream && set.options.MatchMode != acregexp.FindAllNonOverlapping {
		fmt.Fprintln(stderr, "acregexp: -bench-stream requires MatchMode=1; FindAny stops matching after its first result")
		return 2
	}
	output := bufio.NewWriter(stdout)
	if *checkPath != "" {
		source, openErr := os.Open(*checkPath)
		if openErr != nil {
			fmt.Fprintln(stderr, "acregexp: open suite:", openErr)
			return 2
		}
		suite, loadErr := loadSuite(source)
		source.Close()
		if loadErr != nil {
			fmt.Fprintln(stderr, "acregexp: suite:", loadErr)
			return 2
		}
		err = checkRules(set, program, suite, output)
	} else if *explain {
		err = json.NewEncoder(output).Encode(program.Explain())
	} else {
		input := stdin
		if flags.NArg() == 1 && flags.Arg(0) != "-" {
			source, openErr := os.Open(flags.Arg(0))
			if openErr != nil {
				fmt.Fprintln(stderr, "acregexp: open input:", openErr)
				return 1
			}
			defer source.Close()
			input = source
		}
		if benchmark {
			var report *benchmarkReport
			report, err = benchmarkRules(set, program, input, *iterations, *stream)
			if err == nil {
				err = json.NewEncoder(output).Encode(report)
			}
		} else {
			err = scanInput(program, input, output)
		}
	}
	// Preserve valid prefix results on a late input error, and do not hide a
	// simultaneous output/flush error behind it.
	err = errors.Join(err, output.Flush())
	if err != nil {
		fmt.Fprintln(stderr, "acregexp:", err)
		return 1
	}
	return 0
}

func loadProgram(reader io.Reader) (*acregexp.Program, error) {
	set, err := loadRuleSet(reader)
	if err != nil {
		return nil, err
	}
	return set.compile(set.options)
}

func (set *ruleSet) compile(options acregexp.Options) (*acregexp.Program, error) {
	program, err := acregexp.CompileSet(set.rules, options)
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	return program, nil
}

func decodeDocument(reader io.Reader, target any, kind string) error {
	data, err := io.ReadAll(io.LimitReader(reader, maxRulesBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxRulesBytes {
		return fmt.Errorf("%s size exceeds %d bytes", kind, maxRulesBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%s JSON must be valid UTF-8", kind)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("expected one JSON object")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func loadRuleSet(reader io.Reader) (*ruleSet, error) {
	config := &commandConfig{Options: acregexp.Options{MatchMode: acregexp.FindAllNonOverlapping}}
	if err := decodeDocument(reader, &config, "rules"); err != nil {
		return nil, err
	}
	if config == nil {
		return nil, fmt.Errorf("rules must be a JSON object")
	}
	rules := make([]acregexp.Rule, len(config.Rules))
	for i, rule := range config.Rules {
		if rule == nil {
			return nil, fmt.Errorf("rule %d is null", i)
		}
		if rule.Expr == nil {
			return nil, fmt.Errorf("rule %d requires a non-null Expr string", i)
		}
		rules[i] = acregexp.Rule{
			ID:       rule.ID,
			Name:     rule.Name,
			Expr:     *rule.Expr,
			Flags:    rule.Flags,
			Priority: rule.Priority,
		}
	}
	return &ruleSet{rules: rules, options: config.Options}, nil
}

func scanInput(program *acregexp.Program, input io.Reader, output io.Writer) error {
	encoder := json.NewEncoder(output)
	var writeErr error
	err := program.NewScanner().ScanReader(input, func(match acregexp.Match) bool {
		writeErr = encoder.Encode(commandMatch{RuleID: match.RuleID, Start: match.Start, End: match.End})
		return writeErr == nil
	})
	if writeErr != nil {
		return writeErr
	}
	return err
}
