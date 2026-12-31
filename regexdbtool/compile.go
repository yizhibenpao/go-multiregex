package regexdbtool

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	acregexp "github.com/yizhibenpao/go-multiregex"
)

const (
	defaultScannerBuffer = 64 << 10
	maxScannerToken      = 16 << 20
)

// Options controls text-rule parsing and database compilation.
type Options struct {
	Flags      acregexp.Flags
	Mode       acregexp.Mode
	MaxStates  int
	MaxACNodes int
}

// Parse reads rules in the form "ID:REGULAR_EXPRESSION".
// Empty lines and lines whose first byte is '#' are ignored. The first colon
// separates the numeric ID from the expression; later colons belong to the
// expression.
func Parse(reader io.Reader) ([]acregexp.Expression, error) {
	if reader == nil {
		return nil, fmt.Errorf("regexdbtool: nil input")
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, defaultScannerBuffer), maxScannerToken)
	var expressions []acregexp.Expression
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || line[0] == '#' {
			continue
		}
		separator := strings.IndexByte(line, ':')
		if separator <= 0 {
			return nil, fmt.Errorf("regexdbtool: line %d: expected ID:REGEX", lineNumber)
		}
		idText := strings.TrimSpace(line[:separator])
		id, err := strconv.ParseUint(idText, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("regexdbtool: line %d: invalid rule ID %q: %w", lineNumber, idText, err)
		}
		expressions = append(expressions, acregexp.Expression{
			ID:      uint32(id),
			Pattern: line[separator+1:],
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("regexdbtool: read rules: %w", err)
	}
	if len(expressions) == 0 {
		return nil, fmt.Errorf("regexdbtool: no rules")
	}
	return expressions, nil
}

// CompileReader parses and compiles one text rule file.
func CompileReader(reader io.Reader, options Options) ([]byte, acregexp.Info, error) {
	expressions, err := Parse(reader)
	if err != nil {
		return nil, acregexp.Info{}, err
	}
	return CompileExpressions(expressions, options)
}

// CompileExpressions compiles an already parsed rule set.
func CompileExpressions(expressions []acregexp.Expression, options Options) ([]byte, acregexp.Info, error) {
	db, err := compileExpressions(expressions, options)
	if err != nil {
		return nil, acregexp.Info{}, err
	}
	data, err := db.MarshalBinary()
	if err != nil {
		return nil, acregexp.Info{}, err
	}
	return data, db.Info(), nil
}

func compileExpressions(expressions []acregexp.Expression, options Options) (*acregexp.Database, error) {
	if len(expressions) == 0 {
		return nil, fmt.Errorf("regexdbtool: no rules")
	}
	if options.Mode == 0 {
		options.Mode = acregexp.ModeBlock
	}
	for i := range expressions {
		expressions[i].Flags |= options.Flags
	}
	return acregexp.Compile(expressions, acregexp.CompileOptions{
		Mode:       options.Mode,
		MaxStates:  options.MaxStates,
		MaxACNodes: options.MaxACNodes,
	})
}

// CompileFile compiles input and writes an architecture-independent database.
func CompileFile(inputPath, outputPath string, options Options) (acregexp.Info, error) {
	input, err := os.Open(inputPath)
	if err != nil {
		return acregexp.Info{}, fmt.Errorf("regexdbtool: open input %q: %w", inputPath, err)
	}
	data, info, compileErr := CompileReader(input, options)
	closeErr := input.Close()
	if compileErr != nil {
		return acregexp.Info{}, compileErr
	}
	if closeErr != nil {
		return acregexp.Info{}, fmt.Errorf("regexdbtool: close input %q: %w", inputPath, closeErr)
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return acregexp.Info{}, fmt.Errorf("regexdbtool: write output %q: %w", outputPath, err)
	}
	return info, nil
}

// CompileFileWithBlockAOT parses and compiles once, then writes the unchanged v8
// database and a generic boolean sidecar. planPath is explicit; no target is
// inferred from the host. Unsupported semantics or compiler-budget exhaustion
// return an error and the compiler report before either output is written.
func CompileFileWithBlockAOT(inputPath, outputPath, planPath string, options Options) (acregexp.Info, acregexp.BlockAOTReport, error) {
	var report acregexp.BlockAOTReport
	output, err := filepath.Abs(outputPath)
	if err != nil {
		return acregexp.Info{}, report, err
	}
	planOutput, err := filepath.Abs(planPath)
	if err != nil {
		return acregexp.Info{}, report, err
	}
	inputName, err := filepath.Abs(inputPath)
	if err != nil {
		return acregexp.Info{}, report, err
	}
	samePath := func(a, b string) bool {
		if a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b) {
			return true
		}
		aInfo, aErr := os.Stat(a)
		bInfo, bErr := os.Stat(b)
		return aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo)
	}
	if planPath == "" || samePath(output, planOutput) || samePath(inputName, planOutput) {
		return acregexp.Info{}, report, fmt.Errorf("regexdbtool: sidecar requires a separate output path")
	}
	input, err := os.Open(inputPath)
	if err != nil {
		return acregexp.Info{}, report, fmt.Errorf("regexdbtool: open input %q: %w", inputPath, err)
	}
	expressions, parseErr := Parse(input)
	closeErr := input.Close()
	if parseErr != nil {
		return acregexp.Info{}, report, parseErr
	}
	if closeErr != nil {
		return acregexp.Info{}, report, fmt.Errorf("regexdbtool: close input %q: %w", inputPath, closeErr)
	}
	db, err := compileExpressions(expressions, options)
	if err != nil {
		return acregexp.Info{}, report, err
	}
	data, err := db.MarshalBinary()
	if err != nil {
		return acregexp.Info{}, report, err
	}
	plan, report, err := acregexp.CompileBlockAOT(context.Background(), db, acregexp.BlockAOTOptions{})
	if err != nil {
		return acregexp.Info{}, report, err
	}
	if plan == nil {
		return acregexp.Info{}, report, fmt.Errorf("%w: %s", acregexp.ErrInvalidBlockAOTPlan, report.FallbackReason)
	}
	sidecar, err := plan.MarshalBinary(db)
	if err != nil {
		return acregexp.Info{}, report, err
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return acregexp.Info{}, report, fmt.Errorf("regexdbtool: write output %q: %w", outputPath, err)
	}
	if err := os.WriteFile(planPath, sidecar, 0644); err != nil {
		return acregexp.Info{}, report, fmt.Errorf("regexdbtool: write sidecar %q: %w", planPath, err)
	}
	return db.Info(), report, nil
}
