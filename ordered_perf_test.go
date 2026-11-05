package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func TestReplayEmptyPendingPreservesEvidence(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		t.Run(fmt.Sprintf("pooled=%t", pooled), func(t *testing.T) {
			memo := newReplayMemo(4096)
			if pooled {
				if err := memo.record(1, []orderedThread{{state: 2}}); err != nil {
					t.Fatal(err)
				}
				memo.discardPending()
			}
			bytes, pages, free := memo.bytes, memo.pages, len(memo.free)
			allocs := testing.AllocsPerRun(100, func() {
				memo.discardPending()
				if err := memo.confirm(); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 || memo.bytes != bytes || memo.pages != pages || len(memo.free) != free {
				t.Fatalf("empty operations changed storage: allocs=%v memo=%+v", allocs, memo)
			}
			if err := memo.record(65, []orderedThread{{state: 3}}); err != nil {
				t.Fatal(err)
			}
			if err := memo.confirm(); err != nil {
				t.Fatal(err)
			}
			memo.discardPending()
			if err := memo.confirm(); err != nil || !memo.at(65).contains(3, 65) {
				t.Fatal("empty operations dropped committed proof")
			}
			if pooled && memo.pages != pages {
				t.Fatal("pooled page was not reused")
			}
		})
	}
}

func TestOrderedProfileCorpus(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `https?://[a-z0-9./_-]+`},
		{ID: 2, Expr: `[a-z_][a-z0-9_]{2,16}`},
		{ID: 3, Expr: `[0-9]{1,4}(?:-[0-9]{1,4}){2}`},
	}
	data := bytes.Repeat([]byte("visit https://example.com/path user_name 2026-10-24 "), 128)
	want, err := orderedGoOracle(rules, data, FindAllNonOverlapping)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: enabled})
		if err != nil {
			t.Fatal(err)
		}
		got, s := scanPlanChunks(t, p, data, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("profile corpus changed results: dfa=%t", enabled)
		}
		t.Logf("dfa=%t stats=%+v", enabled, s.Stats())
	}
}

func BenchmarkReplayEmptyPending(b *testing.B) {
	for _, pooled := range []bool{false, true} {
		b.Run(fmt.Sprintf("pooled=%t", pooled), func(b *testing.B) {
			memo := newReplayMemo(4096)
			if pooled {
				if err := memo.record(1, []orderedThread{{state: 2}}); err != nil {
					b.Fatal(err)
				}
				memo.discardPending()
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				memo.discardPending()
				if err := memo.confirm(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
