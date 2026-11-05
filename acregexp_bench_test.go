package acregexp

import (
	"bytes"
	"strconv"
	"testing"
)

func BenchmarkScanAC(b *testing.B) {
	expressions := make([]Expression, 256)
	for i := range expressions {
		expressions[i] = Expression{
			ID:      uint32(i + 1),
			Pattern: "key" + strconv.Itoa(i),
		}
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog "), 1024)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := db.Scan(data, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScanNFA(b *testing.B) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `https?://[A-Za-z0-9./_-]+`},
		{ID: 2, Pattern: `\b[A-Za-z_][A-Za-z0-9_]{2,31}\b`},
		{ID: 3, Pattern: `\d{1,4}(?:-\d{1,4}){2}`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("visit https://example.com/path and user_name 2026-10-23 "), 1024)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := db.Scan(data, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkScanNFAScratch(b *testing.B) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `https?://[A-Za-z0-9./_-]+`},
		{ID: 2, Pattern: `\b[A-Za-z_][A-Za-z0-9_]{2,31}\b`},
		{ID: 3, Pattern: `\d{1,4}(?:-\d{1,4}){2}`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		b.Fatal(err)
	}
	scratch, err := db.AllocateScratch()
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("visit https://example.com/path and user_name 2026-10-23 "), 1024)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := db.ScanWithScratch(scratch, data, nil); err != nil {
			b.Fatal(err)
		}
	}
}
