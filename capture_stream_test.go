package acregexp

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestCaptureScannerChunksReaderAndReset(t *testing.T) {
	cases := []struct {
		name string
		mode InputMode
		expr string
		data []byte
	}{
		{
			name: "byte",
			expr: `(?P<head>a+)(b)?`,
			data: []byte("aa!aab"),
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			expr: `(?i:(é+))(界)?`,
			data: []byte("éé界x"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{
				InputMode: tc.mode, MatchMode: FindAllNonOverlapping,
			})
			if err != nil {
				t.Fatal(err)
			}
			want := captureResults(t, p, tc.data)
			scanner := p.NewCaptureScanner()
			if scanner == nil {
				t.Fatal("NewCaptureScanner returned nil")
			}
			var got []CaptureMatch
			callbacks := 0
			emit := func(match CaptureMatch) bool {
				callbacks++
				got = append(got, match)
				return true
			}
			for offset := 0; offset < len(tc.data); {
				width := 1
				if tc.name == "utf8" && offset+width < len(tc.data) {
					width = 2
				}
				if width > len(tc.data)-offset {
					width = len(tc.data) - offset
				}
				final := offset+width == len(tc.data)
				if err := scanner.ScanBytes(tc.data[offset:offset+width], final, emit); err != nil {
					t.Fatal(err)
				}
				if !final && callbacks != 0 {
					t.Fatalf("capture callback fired before final chunk: %d", callbacks)
				}
				offset += width
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("chunked captures=%v want=%v", got, want)
			}
			if scanner.BufferedBytes() != len(tc.data) {
				t.Fatalf("buffered bytes=%d want=%d", scanner.BufferedBytes(), len(tc.data))
			}
			if err := scanner.ScanBytes(nil, true, emit); !errors.Is(err, ErrClosedStream) {
				t.Fatalf("closed capture scanner error=%v", err)
			}

			scanner.Reset()
			got = nil
			if err := scanner.ScanReader(strings.NewReader(string(tc.data)), emit); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("reader captures=%v want=%v", got, want)
			}

			scanner.Reset()
			got = nil
			vectored := make([][]byte, 0, len(tc.data)+1)
			for _, b := range tc.data {
				vectored = append(vectored, []byte{b}, nil)
			}
			if err := scanner.ScanVectored(vectored, emit); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("vectored captures=%v want=%v", got, want)
			}
		})
	}
}

func TestCaptureScannerReaderErrorResumeAndLimits(t *testing.T) {
	const readerErr = captureScannerReaderError("capture reader interrupted")
	p, err := CompileSet([]Rule{
		{ID: 1, Expr: `(?P<word>a+)`},
	}, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxCaptureInputBytes: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewCaptureScanner()
	reader := &captureScannerFailingReader{data: []byte("aa"), err: readerErr}
	if err := scanner.ScanReader(reader, nil); !errors.Is(err, readerErr) {
		t.Fatalf("reader error=%v want=%v", err, readerErr)
	}
	if scanner.BufferedBytes() != 2 {
		t.Fatalf("retained bytes=%d want=2", scanner.BufferedBytes())
	}
	var got []CaptureMatch
	if err := scanner.ScanReader(strings.NewReader("a"), func(match CaptureMatch) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Start != 0 || got[0].End != 3 {
		t.Fatalf("resumed captures=%v", got)
	}

	scanner.Reset()
	if err := scanner.ScanBytes([]byte("abc"), false, nil); err != nil {
		t.Fatal(err)
	}
	err = scanner.ScanBytes([]byte("de"), false, nil)
	if !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("capture input limit error=%v", err)
	}
	if !errors.Is(scanner.ScanBytes(nil, true, nil), ErrResourceLimit) {
		t.Fatal("resource limit was not sticky")
	}
	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureScannerCallbackTerminationAndValidation(t *testing.T) {
	if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{
		Limits: Limits{MaxCaptureInputBytes: -1},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("negative capture input limit error=%v", err)
	}
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewCaptureScanner()
	err = scanner.ScanBytes([]byte("a"), true, func(CaptureMatch) bool { return false })
	if !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback termination=%v", err)
	}
	if !errors.Is(scanner.ScanBytes(nil, true, nil), ErrScanTerminated) {
		t.Fatal("terminated capture scanner resumed")
	}
	scanner.Reset()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatal(err)
	}

	if err := (*CaptureScanner)(nil).ScanBytes(nil, true, nil); !errors.Is(err, ErrInvalidCaptureScanner) {
		t.Fatalf("nil capture scanner error=%v", err)
	}
	if err := scanner.ScanReader(nil, nil); !errors.Is(err, ErrInvalidCaptureScanner) {
		t.Fatalf("nil reader error=%v", err)
	}
	if err := (*CaptureScanner)(nil).ScanVectored(nil, nil); !errors.Is(err, ErrInvalidCaptureScanner) {
		t.Fatalf("nil capture vectored scanner error=%v", err)
	}
}

func TestCaptureScannerConcurrentReuse(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<head>a+)(b)?`}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("aa!aab")
	want := captureResults(t, p, data)
	const workers = 12
	failures := make(chan error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func(seed int) {
			defer wg.Done()
			scanner := p.NewCaptureScanner()
			if scanner == nil {
				failures <- ErrInvalidCaptureScanner
				return
			}
			for round := 0; round < 4; round++ {
				var got []CaptureMatch
				for offset := 0; offset < len(data); {
					width := 1 + (seed+round+offset)%3
					if width > len(data)-offset {
						width = len(data) - offset
					}
					final := offset+width == len(data)
					err := scanner.ScanBytes(data[offset:offset+width], final, func(match CaptureMatch) bool {
						got = append(got, match)
						return true
					})
					if err != nil {
						failures <- err
						return
					}
					offset += width
				}
				if !reflect.DeepEqual(got, want) {
					failures <- &captureScannerMismatch{got: got, want: want}
					return
				}
				scanner.Reset()
			}
		}(worker)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func TestCaptureScannerLargeBoundedInput(t *testing.T) {
	const size = 1 << 20
	p, err := CompileSet([]Rule{{ID: 1, Expr: `\A(?P<body>a+)\z`}}, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxCaptureInputBytes: size},
	})
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{'a'}, size)
	scanner := p.NewCaptureScanner()
	var got []CaptureMatch
	for offset := 0; offset < len(data); {
		end := offset + 32*1024
		if end > len(data) {
			end = len(data)
		}
		if err := scanner.ScanBytes(data[offset:end], end == len(data), func(match CaptureMatch) bool {
			got = append(got, match)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		offset = end
	}
	if len(got) != 1 || got[0].Start != 0 || got[0].End != size ||
		len(got[0].Captures) != 2 || got[0].Captures[1].Start != 0 ||
		got[0].Captures[1].End != size {
		t.Fatalf("large bounded capture=%v", got)
	}
	if scanner.BufferedBytes() != size {
		t.Fatalf("large buffered bytes=%d want=%d", scanner.BufferedBytes(), size)
	}
}

type captureScannerMismatch struct {
	got  []CaptureMatch
	want []CaptureMatch
}

func (e *captureScannerMismatch) Error() string {
	return "acregexp: concurrent capture scanner result mismatch"
}

type captureScannerReaderError string

func (e captureScannerReaderError) Error() string { return string(e) }

type captureScannerFailingReader struct {
	data []byte
	err  error
	done bool
}

func (r *captureScannerFailingReader) Read(dst []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(dst, r.data), r.err
}
