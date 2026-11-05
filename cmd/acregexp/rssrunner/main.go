// Command rssrunner runs one child process, captures its stdout/stderr, and
// records process-level memory observations without entering the child hot
// path. It is a release-evidence helper, not part of the matching library.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"time"
)

type report struct {
	Schema             int      `json:"schema"`
	Command            []string `json:"command"`
	PID                int      `json:"pid"`
	ExitCode           int      `json:"exit_code"`
	RSSPeakBytes       uint64   `json:"rss_peak_bytes"`
	PrivatePeakBytes   uint64   `json:"private_peak_bytes"`
	RSSSupported       bool     `json:"rss_supported"`
	PrivateSupported   bool     `json:"private_supported"`
	SampleMilliseconds int      `json:"sample_milliseconds"`
	Samples            int      `json:"samples"`
	MemorySource       string   `json:"memory_source"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("acregexp-rssrunner", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	stdoutPath := flags.String("stdout", "", "child stdout path")
	stderrPath := flags.String("stderr", "", "child stderr path")
	reportPath := flags.String("report", "", "memory report JSON path")
	sampleMilliseconds := flags.Int("sample-ms", 10, "sampling interval in milliseconds (1..1000)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	command := flags.Args()
	if len(command) != 0 && command[0] == "--" {
		command = command[1:]
	}
	if *stdoutPath == "" || *stderrPath == "" || *reportPath == "" ||
		len(command) == 0 || *sampleMilliseconds < 1 || *sampleMilliseconds > 1000 {
		fmt.Fprintln(os.Stderr, "usage: acregexp-rssrunner -stdout FILE -stderr FILE -report FILE [-sample-ms 1..1000] -- COMMAND [ARGS...]")
		return 2
	}

	stdout, err := os.Create(*stdoutPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rssrunner: create stdout:", err)
		return 2
	}
	defer stdout.Close()
	stderr, err := os.Create(*stderrPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rssrunner: create stderr:", err)
		return 2
	}
	defer stderr.Close()

	child := exec.Command(command[0], command[1:]...)
	child.Stdout = stdout
	child.Stderr = stderr
	if err := child.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "rssrunner: start child:", err)
		return 1
	}

	wait := make(chan error, 1)
	go func() {
		wait <- child.Wait()
	}()
	ticker := time.NewTicker(time.Duration(*sampleMilliseconds) * time.Millisecond)
	defer ticker.Stop()
	var rssPeak, privatePeak uint64
	samples := 0
	rssSupported := false
	privateSupported := false
	sample := func() {
		rss, private, rssOK, privateOK := processMemory(child.Process.Pid)
		if rssOK {
			rssSupported = true
			samples++
			if rss > rssPeak {
				rssPeak = rss
			}
			if private > privatePeak {
				privatePeak = private
			}
		}
		if privateOK {
			privateSupported = true
		}
	}

	var waitErr error
	for {
		select {
		case waitErr = <-wait:
			goto waited
		case <-ticker.C:
			sample()
		}
	}
waited:
	sample()
	if usagePeak := peakProcessRSS(child.ProcessState); usagePeak > rssPeak {
		rssPeak = usagePeak
		rssSupported = true
	}
	exitCode := 1
	if child.ProcessState != nil && child.ProcessState.Exited() {
		exitCode = child.ProcessState.ExitCode()
		if exitCode < 0 {
			exitCode = 1
		}
	}
	source := "unsupported"
	if rssSupported {
		source = "procfs+wait4"
	}
	result := report{
		Schema:             1,
		Command:            append([]string(nil), command...),
		PID:                child.Process.Pid,
		ExitCode:           exitCode,
		RSSPeakBytes:       rssPeak,
		PrivatePeakBytes:   privatePeak,
		RSSSupported:       rssSupported,
		PrivateSupported:   privateSupported,
		SampleMilliseconds: *sampleMilliseconds,
		Samples:            samples,
		MemorySource:       source,
	}
	if err := writeReport(*reportPath, result); err != nil {
		fmt.Fprintln(os.Stderr, "rssrunner: write report:", err)
		return 1
	}
	if waitErr != nil || exitCode != 0 {
		if waitErr != nil && !errors.Is(waitErr, os.ErrProcessDone) {
			fmt.Fprintln(os.Stderr, "rssrunner: child:", waitErr)
		}
		return exitCode
	}
	return 0
}

func writeReport(path string, value report) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
