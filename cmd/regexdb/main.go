// Command regexdb compiles ID:regular-expression text files into a
// go-multiregex serialized block database.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	acregexp "github.com/yizhibenpao/go-multiregex"
	"github.com/yizhibenpao/go-multiregex/regexdbtool"
)

func main() {
	var (
		inputPath  string
		outputPath string
		planPath   string
		flagsText  string
		modeText   string
	)
	flag.StringVar(&inputPath, "input", "", "input text file containing ID:REGEX rules")
	flag.StringVar(&outputPath, "output", "", "output serialized database file")
	flag.StringVar(&planPath, "block-aot-output", "", "optional generic BlockAny sidecar output, e.g. perex.generic.plan")
	flag.StringVar(&flagsText, "flags", "dotall,multiline,som-leftmost", "comma-separated expression flags")
	flag.StringVar(&modeText, "mode", "block", "database mode: block, stream, or vectored")
	flag.Parse()
	if inputPath == "" || outputPath == "" {
		fmt.Fprintln(os.Stderr, "usage: regexdb -input rules.txt -output rules.db [-block-aot-output rules.generic.plan] [-flags dotall,multiline,som-leftmost] [-mode block]")
		os.Exit(2)
	}
	flags, err := parseFlags(flagsText)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	mode, err := parseMode(modeText)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	options := regexdbtool.Options{
		Flags: flags,
		Mode:  mode,
	}
	var info acregexp.Info
	var report acregexp.BlockAOTReport
	if planPath == "" {
		info, err = regexdbtool.CompileFile(inputPath, outputPath, options)
	} else {
		info, report, err = regexdbtool.CompileFileWithBlockAOT(inputPath, outputPath, planPath, options)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stdout, "compiled %d expressions, %d bytes, mode=%d\n",
		info.Expressions, info.SerializedSize, info.Mode)
	if planPath != "" {
		fmt.Fprintf(os.Stdout, "generic block AOT: %d states, %d classes, %d transition bytes\n",
			report.MinimizedStates, report.ByteClasses, report.TableBytes)
	}
}

func parseMode(value string) (acregexp.Mode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "block":
		return acregexp.ModeBlock, nil
	case "stream":
		return acregexp.ModeStream, nil
	case "vectored", "vector":
		return acregexp.ModeVectored, nil
	default:
		return 0, fmt.Errorf("regexdb: invalid mode %q", value)
	}
}

func parseFlags(value string) (acregexp.Flags, error) {
	var flags acregexp.Flags
	for _, item := range strings.Split(value, ",") {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "":
			continue
		case "caseless", "i":
			flags |= acregexp.FlagCaseless
		case "dotall", "s":
			flags |= acregexp.FlagDotAll
		case "multiline", "m":
			flags |= acregexp.FlagMultiline
		case "single-match":
			flags |= acregexp.FlagSingleMatch
		case "allow-empty":
			flags |= acregexp.FlagAllowEmpty
		case "utf8":
			flags |= acregexp.FlagUTF8
		case "ucp":
			flags |= acregexp.FlagUCP
		case "prefilter":
			flags |= acregexp.FlagPrefilter
		case "som-leftmost":
			flags |= acregexp.FlagSOMLeftmost
		case "quiet":
			flags |= acregexp.FlagQuiet
		case "literal":
			flags |= acregexp.FlagLiteral
		default:
			return 0, fmt.Errorf("regexdb: invalid flag %q", item)
		}
	}
	return flags, nil
}
