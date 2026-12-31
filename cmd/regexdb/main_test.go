package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	acregexp "github.com/yizhibenpao/go-multiregex"
)

func TestRegexdbOptionalBlockAOT(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "regexdb.exe")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	input := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(input, []byte("1:^ab+$\n2:x509\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(dir, "old.db")
	dbPath := filepath.Join(dir, "rules.db")
	planPath := filepath.Join(dir, "rules.generic.plan")
	if output, err := exec.Command(binary, "-input", input, "-output", oldPath).CombinedOutput(); err != nil {
		t.Fatalf("default invocation: %v\n%s", err, output)
	}
	output, err := exec.Command(binary, "-input", input, "-output", dbPath, "-block-aot-output", planPath).CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("generic block AOT:")) {
		t.Fatalf("sidecar invocation: %v\n%s", err, output)
	}
	oldData, _ := os.ReadFile(oldPath)
	data, _ := os.ReadFile(dbPath)
	if !bytes.Equal(oldData, data) {
		t.Fatal("sidecar flag changed the default v8 database bytes")
	}
	db, err := acregexp.Deserialize(data)
	if err != nil {
		t.Fatal(err)
	}
	sidecar, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err = db.WithBlockAOT(sidecar)
	if err != nil || db.BlockAOTBackend() != "generic" {
		t.Fatalf("CLI sidecar cannot load: %v", err)
	}
	if hit, err := db.AnyString("ab\n", nil); !hit || err != nil {
		t.Fatalf("CLI sidecar result=(%v,%v)", hit, err)
	}
	output, err = exec.Command(binary, "-input", input, "-output", dbPath,
		"-block-aot-output", planPath, "-mode", "stream").CombinedOutput()
	if err == nil || !bytes.Contains(output, []byte("unsupported block semantics")) {
		t.Fatalf("unsupported mode did not fail explicitly: %v\n%s", err, output)
	}
	afterDB, _ := os.ReadFile(dbPath)
	afterPlan, _ := os.ReadFile(planPath)
	if !bytes.Equal(afterDB, data) || !bytes.Equal(afterPlan, sidecar) {
		t.Fatal("unsupported CLI invocation replaced existing outputs")
	}
}
