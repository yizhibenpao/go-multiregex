package acregexp

import (
	"fmt"
	"reflect"
	"testing"
)

func TestOrderedCachedRegisterTransfer(t *testing.T) {
	program := &orderedProgram{states: make([]nfaState, 64), ids: []uint32{11, 22}}
	for _, count := range []int{0, 1, 8, 64} {
		for _, oldCount := range []int{0, 1, 8, 64} {
			for _, before := range []bool{false, true} {
				for _, pattern := range []int{-1, 1} {
					for _, matchSource := range []uint32{0, uint32(oldCount / 2), uint32(oldCount)} {
						m := newOrderedMachine(program, Options{EnableDFA: true})
						m.pos, m.steps, m.prev, m.hasPrev = 1000, 17, 'q', true
						m.candidate = Match{RuleID: 11, Start: 3, End: 5}
						m.raw, m.next = make([]orderedThread, oldCount, 64), make([]orderedThread, 64)
						for i := range m.raw {
							m.raw[i] = orderedThread{state: i, start: uint64(100 - i), source: 99}
						}
						for i := range m.next {
							m.next[i] = orderedThread{state: 63, start: 999, source: 77, delay: 3}
						}
						oldRaw, oldNext := m.raw, m.next
						target := &orderedCacheState{raw: make([]int, count)}
						transition := &orderedTransition{
							target: target, sources: make([]uint32, count),
							pattern: pattern, matchSource: matchSource, before: before,
						}
						want := make([]orderedThread, count)
						for i := range target.raw {
							target.raw[i] = 63 - i
							source := (i*7 + 3) % (oldCount + 1)
							transition.sources[i] = uint32(source)
							start := uint64(1000)
							if source < oldCount {
								start = uint64(100 - source)
							}
							want[i] = orderedThread{state: 63 - i, start: start}
						}
						candidate := m.candidate
						if pattern >= 0 {
							start := int64(1000)
							if int(matchSource) < oldCount {
								start = 100 - int64(matchSource)
							}
							candidate = Match{RuleID: 22, Start: start, End: 1000}
						}
						m.applyCached(transition, 'x')
						if !reflect.DeepEqual(m.raw, want) || m.candidate != candidate ||
							m.haveMatch != (pattern >= 0) || m.cache.current != target ||
							&m.raw[:cap(m.raw)][0] != &oldNext[0] ||
							&m.next[:cap(m.next)][0] != &oldRaw[:cap(oldRaw)][0] {
							t.Fatalf("count=%d old=%d before=%t pattern=%d source=%d: transfer changed",
								count, oldCount, before, pattern, matchSource)
						}
						pos, steps, prev := uint64(1000), uint64(17), rune('q')
						if !before {
							pos, steps, prev = 1001, 18, 'x'
						}
						if m.pos != pos || m.steps != steps || m.prev != prev || !m.hasPrev ||
							(pattern >= 0 && (m.matchPrev != 'q' || !m.matchHasPrev)) {
							t.Fatal("cached transfer changed acceptance context or consumed the wrong byte")
						}
					}
				}
			}
		}
	}
}

func BenchmarkOrderedCachedTransfer(b *testing.B) {
	for _, count := range []int{0, 1, 8, 32, 128} {
		b.Run(fmt.Sprintf("threads=%d", count), func(b *testing.B) {
			program := &orderedProgram{states: make([]nfaState, count)}
			m := newOrderedMachine(program, Options{EnableDFA: true})
			m.raw, m.next = make([]orderedThread, count), make([]orderedThread, count)
			target := &orderedCacheState{raw: make([]int, count)}
			transition := &orderedTransition{target: target, sources: make([]uint32, count), pattern: -1}
			for i := range target.raw {
				m.raw[i] = orderedThread{state: i, start: uint64(i)}
				target.raw[i], transition.sources[i] = i, uint32(count-i-1)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				m.applyCached(transition, 'x')
			}
		})
	}
}
