package regexdbtool

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	acregexp "github.com/yizhibenpao/go-multiregex"
)

func TestCompileFileWithBlockAOT(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "rules.txt")
	oldPath := filepath.Join(dir, "old.db")
	dbPath := filepath.Join(dir, "rules.db")
	planPath := filepath.Join(dir, "rules.generic.plan")
	if err := os.WriteFile(input, []byte("1:^ab+$\n2:[0-9]\\.[0-9]+\n3:x509\n"), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{Flags: acregexp.FlagMultiline | acregexp.FlagSOMLeftmost}
	oldInfo, err := CompileFile(input, oldPath, options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(planPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("default interface generated a sidecar: %v", err)
	}
	info, report, err := CompileFileWithBlockAOT(input, dbPath, planPath, options)
	if err != nil {
		t.Fatal(err)
	}
	if info != oldInfo || report.MinimizedStates < 1 || report.ByteClasses < 1 || report.FallbackReason != "" {
		t.Fatalf("metadata differs: info=%+v old=%+v report=%+v", info, oldInfo, report)
	}
	oldData, _ := os.ReadFile(oldPath)
	data, err := os.ReadFile(dbPath)
	if err != nil || !bytes.Equal(data, oldData) {
		t.Fatalf("optional sidecar changed the v8 database: %v", err)
	}
	sidecar, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := acregexp.Deserialize(data)
	if err != nil {
		t.Fatal(err)
	}
	attached, err := db.WithBlockAOT(sidecar)
	if err != nil || attached.BlockAOTBackend() != "generic" {
		t.Fatalf("produced sidecar cannot attach: %v", err)
	}
	for input, want := range map[string]bool{"ab\n": true, "1.2": true, "x509": true, "noise": false, "": false} {
		got, err := attached.AnyString(input, nil)
		if err != nil || got != want {
			t.Fatalf("AnyString(%q)=(%v,%v), want %v", input, got, err, want)
		}
	}
}

func TestCompileFileWithBlockAOTRefusalKeepsOutputs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options Options
	}{
		{"quiet", Options{Flags: acregexp.FlagQuiet}},
		{"utf8", Options{Flags: acregexp.FlagUTF8}},
		{"stream", Options{Mode: acregexp.ModeStream}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "rules.txt")
			dbPath := filepath.Join(dir, "rules.db")
			planPath := filepath.Join(dir, "rules.generic.plan")
			if err := os.WriteFile(input, []byte("1:a+\n"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{dbPath, planPath} {
				if err := os.WriteFile(path, []byte("existing output"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, report, err := CompileFileWithBlockAOT(input, dbPath, planPath, tc.options)
			if !errors.Is(err, acregexp.ErrInvalidBlockAOTPlan) || report.FallbackReason == "" {
				t.Fatalf("unsupported semantics did not report refusal: %v %+v", err, report)
			}
			for _, path := range []string{dbPath, planPath} {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != "existing output" {
					t.Fatalf("compile refusal replaced %q: %q %v", path, data, err)
				}
			}
		})
	}
}

func TestCompileFileWithBlockAOTSeparateOutputPath(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "rules.txt")
	output := filepath.Join(dir, "rules.db")
	if err := os.WriteFile(input, []byte("1:a+\n"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := []string{"", output, filepath.Join(dir, ".", "rules.db"), input, filepath.Join(dir, ".", "rules.txt")}
	if runtime.GOOS == "windows" {
		paths = append(paths, strings.ToUpper(input))
	}
	inputAlias := filepath.Join(dir, "input-hardlink")
	if err := os.Link(input, inputAlias); err == nil {
		paths = append(paths, inputAlias)
	} else {
		t.Logf("input hardlink unavailable: %v", err)
	}
	for _, sidecar := range paths {
		if _, _, err := CompileFileWithBlockAOT(input, output, sidecar, Options{}); err == nil {
			t.Fatalf("accepted sidecar path %q", sidecar)
		}
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid output paths wrote a database: %v", err)
	}
	data, err := os.ReadFile(input)
	if err != nil || string(data) != "1:a+\n" {
		t.Fatalf("invalid sidecar path overwrote input: %q %v", data, err)
	}
}
