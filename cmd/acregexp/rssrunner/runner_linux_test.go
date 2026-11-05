//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunSamplesChildProcess(t *testing.T) {
	dir := t.TempDir()
	stdoutPath := filepath.Join(dir, "stdout")
	stderrPath := filepath.Join(dir, "stderr")
	reportPath := filepath.Join(dir, "report.json")
	if code := run([]string{
		"-stdout", stdoutPath,
		"-stderr", stderrPath,
		"-report", reportPath,
		"-sample-ms", "1",
		"--", "/bin/sh", "-c", "sleep 0.02",
	}); code != 0 {
		t.Fatalf("rssrunner exit code=%d", code)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var got report
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.ExitCode != 0 || !got.RSSSupported || got.RSSPeakBytes == 0 ||
		got.Samples == 0 || got.SampleMilliseconds != 1 {
		t.Fatalf("unexpected report: %+v", got)
	}
	if got.PID <= 0 {
		t.Fatalf("invalid child pid: %+v", got)
	}
}
