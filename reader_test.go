package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

type scannerReaderFunc func([]byte) (int, error)

func (f scannerReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestScannerReaderInvalidCounts(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{-1, -32768, 32769, int(^uint(0) >> 1)} {
		for _, readErr := range []error{nil, io.EOF, io.ErrUnexpectedEOF} {
			t.Run(fmt.Sprintf("%d/%v", n, readErr), func(t *testing.T) {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("invalid reader count panicked: %v", recovered)
					}
				}()
				s, calls, callbacks := p.NewScanner(), 0, 0
				reader := scannerReaderFunc(func([]byte) (int, error) {
					calls++
					if calls > 1 {
						return 0, io.ErrUnexpectedEOF // Bound the old implementation's failure.
					}
					return n, readErr
				})
				err := s.ScanReader(reader, func(Match) bool { callbacks++; return true })
				if !errors.Is(err, ErrInvalidScanner) || calls != 1 || callbacks != 0 || s.closed || s.inputBytes != 0 {
					t.Fatalf("invalid count=%d readErr=%v: err=%v reads=%d callbacks=%d closed=%t bytes=%d",
						n, readErr, err, calls, callbacks, s.closed, s.inputBytes)
				}
				if err := s.ScanReader(strings.NewReader("aa"), nil); err != nil {
					t.Fatalf("invalid read poisoned scanner: %v", err)
				}
			})
		}
	}
}

func TestScannerReaderNoProgressAndResume(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a+b`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "aaa"} {
		s, calls := p.NewScanner(), 0
		var got []Match
		emit := func(m Match) bool { got = append(got, m); return true }
		reader := scannerReaderFunc(func(buffer []byte) (int, error) {
			calls++
			if calls == 1 && prefix != "" {
				return copy(buffer, prefix), nil
			}
			if calls > 101 {
				return 0, io.ErrUnexpectedEOF // Fail promptly rather than hang on old code.
			}
			return 0, nil
		})
		err := s.ScanReader(reader, emit)
		wantReads := 100
		tail := "aaab"
		if prefix != "" {
			wantReads++
			tail = "b"
		}
		if !errors.Is(err, io.ErrNoProgress) || calls != wantReads || s.closed || len(got) != 0 {
			t.Fatalf("prefix=%q err=%v reads=%d want=%d closed=%t matches=%v", prefix, err, calls, wantReads, s.closed, got)
		}
		if err := s.ScanReader(strings.NewReader(tail), emit); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 4}}) {
			t.Fatalf("resume lost input or finalized early: %v", got)
		}
	}
}

func TestScannerReaderIntermittentProgress(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	calls, written := 0, 0
	reader := scannerReaderFunc(func(buffer []byte) (int, error) {
		calls++
		if calls%100 != 0 {
			return 0, nil
		}
		if written == 4 {
			return 0, io.EOF
		}
		written++
		buffer[0] = 'a'
		return 1, nil
	})
	var got []Match
	err = p.NewScanner().ScanReader(reader, func(m Match) bool { got = append(got, m); return true })
	if err != nil || calls != 500 || !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 4}}) {
		t.Fatalf("successful reads did not reset idle count: err=%v reads=%d got=%v", err, calls, got)
	}
}

func TestScannerReaderRejectsStateBeforeRead(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	closed, stopped := p.NewScanner(), p.NewScanner()
	if err := closed.ScanBytes(nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := stopped.ScanBytes([]byte("ab"), false, func(Match) bool { return false }); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("stop fixture: %v", err)
	}
	for _, tc := range []struct {
		name string
		s    *Scanner
		want error
	}{
		{"nil", nil, ErrInvalidScanner},
		{"zero", &Scanner{}, ErrInvalidScanner},
		{"closed", closed, ErrClosedStream},
		{"terminated", stopped, ErrScanTerminated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			err := tc.s.ScanReader(scannerReaderFunc(func([]byte) (int, error) {
				reads++
				return 0, io.ErrUnexpectedEOF
			}), nil)
			if !errors.Is(err, tc.want) || reads != 0 {
				t.Fatalf("unusable scanner consumed reader: err=%v reads=%d want=%v", err, reads, tc.want)
			}
		})
	}
}

func TestScannerReaderDataWithError(t *testing.T) {
	for _, optimized := range []bool{false, true} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `a+b\z`}}, Options{
			MatchMode: FindAllNonOverlapping, EnableDFA: optimized, DisablePrefilter: !optimized,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, endErr := range []error{io.EOF, io.ErrUnexpectedEOF} {
			s, reads := p.NewScanner(), 0
			var got []Match
			emit := func(m Match) bool { got = append(got, m); return true }
			err := s.ScanReader(scannerReaderFunc(func(buffer []byte) (int, error) {
				reads++
				return copy(buffer, "aaab"), endErr
			}), emit)
			if endErr == io.EOF {
				if err != nil || !s.closed {
					t.Fatalf("data+EOF not finalized: err=%v closed=%t", err, s.closed)
				}
			} else {
				if !errors.Is(err, endErr) || s.closed || len(got) != 0 || s.inputBytes != 4 {
					t.Fatalf("data+error not preserved: err=%v closed=%t bytes=%d got=%v", err, s.closed, s.inputBytes, got)
				}
				if err := s.ScanReader(strings.NewReader(""), emit); err != nil {
					t.Fatal(err)
				}
			}
			if reads != 1 || !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 4}}) {
				t.Fatalf("wrong final data: reads=%d got=%v", reads, got)
			}
		}
	}
	p, err := CompileSet([]Rule{{ID: 1, Expr: `a+`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	reads, callbacks := 0, 0
	err = p.NewScanner().ScanReader(scannerReaderFunc(func(buffer []byte) (int, error) {
		reads++
		return copy(buffer, "ab"), io.ErrUnexpectedEOF
	}), func(Match) bool { callbacks++; return false })
	if !errors.Is(err, ErrScanTerminated) || reads != 1 || callbacks != 1 {
		t.Fatalf("reader error masked callback stop: err=%v reads=%d callbacks=%d", err, reads, callbacks)
	}
}

func FuzzScannerReader(f *testing.F) {
	f.Add([]byte("aaab!é界"), []byte{0, 1, 2, 99}, uint8(0))
	f.Add([]byte{0xff, 0, 'a', 'b'}, []byte{1}, uint8(3))
	f.Add([]byte{}, []byte{}, uint8(0xff))
	f.Fuzz(func(t *testing.T, data, schedule []byte, control uint8) {
		if len(data) > 512 || len(schedule) > 64 {
			return
		}
		mode := ByteMode
		if control&1 != 0 {
			mode = UTF8Mode
		}
		expressions := []string{`a+b|b`, `(a?)`, `(?m:^a|b\z)`, `(a.*z)|(a)`}
		p, err := CompileSet([]Rule{{ID: 1, Expr: expressions[int(control>>2)%len(expressions)]}}, Options{
			InputMode: mode, MatchMode: FindAllNonOverlapping, EnableDFA: control&2 != 0,
			DisablePrefilter: control&16 != 0,
		})
		if err != nil {
			t.Fatal(err)
		}
		offset, calls := 0, 0
		reader := scannerReaderFunc(func(buffer []byte) (int, error) {
			calls++
			if offset == len(data) {
				return 0, io.EOF
			}
			code := byte(calls)
			if len(schedule) != 0 {
				code = schedule[(calls-1)%len(schedule)]
			}
			if code&3 == 0 && calls%5 != 0 {
				return 0, nil
			}
			n := 1 + int(code)%31
			if n > len(data)-offset {
				n = len(data) - offset
			}
			copy(buffer, data[offset:offset+n])
			offset += n
			if offset == len(data) && control&32 != 0 {
				return n, io.EOF
			}
			return n, nil
		})
		var got, want []Match
		err = p.NewScanner().ScanReader(reader, func(m Match) bool { got = append(got, m); return true })
		wantErr := p.NewScanner().ScanBytes(data, true, func(m Match) bool { want = append(want, m); return true })
		if mode == UTF8Mode && !utf8.Valid(data) {
			if err == nil || wantErr == nil {
				t.Fatalf("invalid UTF-8 accepted: reader=%v block=%v", err, wantErr)
			}
			return
		}
		if err != nil || wantErr != nil || !reflect.DeepEqual(got, want) || calls > len(data)*5+1 {
			t.Fatalf("reader differs: input=%q err=%v/%v reads=%d got=%v want=%v", data, err, wantErr, calls, got, want)
		}
		// Invalid counts must be rejected before slicing, including when the
		// Reader simultaneously reports EOF or another error.
		s := p.NewScanner()
		count := len(data) + 32769
		if control&64 != 0 {
			count = -count
		}
		readErr := error(nil)
		if control&128 != 0 {
			readErr = io.EOF
		}
		err = s.ScanReader(scannerReaderFunc(func([]byte) (int, error) { return count, readErr }), nil)
		if !errors.Is(err, ErrInvalidScanner) || s.closed || s.inputBytes != 0 {
			t.Fatalf("invalid Read count not isolated: %d err=%v", count, err)
		}
		if err := s.ScanReader(bytes.NewReader(data), nil); err != nil {
			t.Fatalf("failed reader poisoned valid scanner: %v", err)
		}
	})
}
