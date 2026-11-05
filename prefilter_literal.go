package acregexp

// LiteralSearcher is the streaming protocol shared by literal backends.
// Atom IDs identify distinct nonempty literals in the compiled index.
// Scan reports all overlapping hits in nondecreasing end order; equal-end
// ordering is unspecified. End is exclusive and relative to the current
// chunk, including hits that start in an earlier chunk. Returning false
// stops this searcher until Reset. A nil callback only consumes input.
type LiteralSearcher interface {
	Reset()
	Scan(data []byte, emit func(atomID uint32, end int) bool)
}

// LiteralBackend identifies a compiled prefilter, not the final regex matcher.
type LiteralBackend uint8

const (
	LiteralBackendNone LiteralBackend = iota
	LiteralBackendAC
	LiteralBackendBMH
	LiteralBackendWuManber
	LiteralBackendTwoWay
)

func (b LiteralBackend) String() string {
	switch b {
	case LiteralBackendAC:
		return "ac"
	case LiteralBackendBMH:
		return "bmh"
	case LiteralBackendWuManber:
		return "wu-manber"
	case LiteralBackendTwoWay:
		return "two-way"
	default:
		return "none"
	}
}

type literalSearchAtom struct {
	value      []byte
	node, next uint32
}

type literalSearchIndex struct {
	atoms    []literalSearchAtom
	pool     []byte
	shift    [256]uint32
	heads    [256]uint32
	span     int
	maxLen   int
	backend  LiteralBackend
	cut      int
	period   int
	remember int
}

// The compact AC remains the canonical deduplicated index and the bounded-work
// fallback. Additional skip tables and one scanner's history must fit the same
// budget; failure to add a backend leaves the already bounded AC intact.
func (p *prefixIndex) chooseLiteralBackend(enableWM bool, memory *prefixMemory) {
	p.backend = LiteralBackendAC
	count, minLen, maxLen := 0, int(^uint(0)>>1), 0
	for _, node := range p.nodes {
		if node.output == 0 {
			continue
		}
		length := int(node.depth)
		count++
		if length < minLen {
			minLen = length
		}
		if length > maxLen {
			maxLen = length
		}
	}
	switch {
	case minLen < 8:
		p.backendReason = "short literals retain AC"
		return
	case count == 1:
		p.backend = LiteralBackendBMH
		p.backendReason = "one distinct long literal"
		if minLen >= 32 {
			p.backend = LiteralBackendTwoWay
			p.backendReason = "one distinct literal of at least 32 bytes; linear Two-Way verification"
		}
	case !enableWM:
		p.backendReason = "multiple literals; Wu-Manber disabled"
		return
	case count > 32 || maxLen > minLen*4:
		p.backendReason = "literal count or length spread favors AC"
		return
	default:
		p.backend = LiteralBackendWuManber
		p.backendReason = "small long-literal set with bounded length spread"
	}
	if !p.buildLiteralBackend(p.backend, memory) {
		p.backend = LiteralBackendAC
		p.backendReason = "skip tables/history exceed remaining AC budget"
	}
}

func (p *prefixIndex) buildLiteralBackend(backend LiteralBackend, memory *prefixMemory) bool {
	count, minLen, maxLen := 0, int(^uint(0)>>1), 0
	var total int64
	for _, node := range p.nodes {
		if node.output == 0 {
			continue
		}
		length := int(node.depth)
		total += int64(length)
		count++
		if length < minLen {
			minLen = length
		}
		if length > maxLen {
			maxLen = length
		}
	}
	if count == 0 || count > 32 || minLen == 0 ||
		(backend == LiteralBackendBMH || backend == LiteralBackendTwoWay) && count != 1 ||
		backend == LiteralBackendWuManber && minLen < 2 {
		return false
	}
	if backend != LiteralBackendBMH && backend != LiteralBackendWuManber && backend != LiteralBackendTwoWay {
		return false
	}
	// Tables/header, atom headers, shared byte pool, circular history and
	// scanner/callback allowance. Conservative on both 64- and 32-bit Go.
	cost := int64(2304+128) + int64(count)*32 + total + int64(maxLen-1)
	if cost > memory.limit-memory.used {
		return false
	}
	index := &literalSearchIndex{
		atoms: make([]literalSearchAtom, 0, count), pool: make([]byte, int(total)),
		span: minLen, maxLen: maxLen, backend: backend,
	}
	// Reconstruct each distinct terminal once. These parent arrays are
	// compilation workspace, not retained scanner/index storage.
	parents := make([]uint32, len(p.nodes))
	values := make([]byte, len(p.nodes))
	for at, node := range p.nodes {
		for edge := node.edge; edge != 0; edge = p.edges[edge].next {
			child := p.edges[edge]
			parents[child.to], values[child.to] = uint32(at), child.value
		}
	}
	offset := 0
	for at, node := range p.nodes {
		if node.output == 0 {
			continue
		}
		length := int(node.depth)
		literal := index.pool[offset : offset+length]
		state := uint32(at)
		for i := length - 1; i >= 0; i-- {
			literal[i], state = values[state], parents[state]
		}
		index.atoms = append(index.atoms, literalSearchAtom{value: literal, node: uint32(at)})
		offset += length
	}
	switch backend {
	case LiteralBackendBMH:
		index.buildBMH()
	case LiteralBackendWuManber:
		index.buildWuManber()
	case LiteralBackendTwoWay:
		index.buildTwoWay()
	}
	p.search, p.backend = index, backend
	memory.used += cost
	return true
}

type literalSearchMachine struct {
	index    *prefixIndex
	history  []byte
	head     int
	size     int
	next     int
	state    uint32
	stopped  bool
	fallback bool
	checks   uint64
	memory   int
}

var _ LiteralSearcher = (*literalSearchMachine)(nil)

func newLiteralSearcher(index *prefixIndex) *literalSearchMachine {
	s := &literalSearchMachine{index: index}
	if index.search != nil {
		s.history = make([]byte, index.search.maxLen-1)
	}
	s.Reset()
	return s
}

func (s *literalSearchMachine) Reset() {
	s.head, s.size, s.state, s.checks = 0, 0, 0, 0
	s.stopped, s.fallback, s.next = false, false, 1
	s.memory = 0
	if s.index.search != nil {
		s.next = s.index.search.span
	}
}

func (s *literalSearchMachine) Scan(data []byte, emit func(uint32, int) bool) {
	if s.stopped || len(data) == 0 {
		return
	}
	if s.index.search == nil || s.fallback {
		s.scanAC(data, 0, emit)
		return
	}
	if s.index.search.backend == LiteralBackendTwoWay {
		s.scanTwoWay(data, emit)
		return
	}
	s.scanSkipped(data, emit)
}

func (s *literalSearchMachine) scanAC(data []byte, suppress int, emit func(uint32, int) bool) {
	for at, value := range data {
		s.state = s.index.step(s.state, value)
		s.checks++
		if at < suppress || emit == nil {
			continue
		}
		for node := s.state; node != 0; node = s.index.nodes[node].dict {
			if s.index.nodes[node].output != 0 && !emit(node, at+1) {
				s.stopped = true
				return
			}
		}
	}
}

func (s *literalSearchMachine) byteAt(data []byte, at int) byte {
	if at >= s.size {
		return data[at-s.size]
	}
	return s.history[(s.head+at)%len(s.history)]
}

func (s *literalSearchMachine) retain(data []byte) {
	capacity := len(s.history)
	if capacity == 0 {
		return
	}
	if len(data) >= capacity {
		copy(s.history, data[len(data)-capacity:])
		s.head, s.size = 0, capacity
		return
	}
	at := (s.head + s.size) % capacity
	n := copy(s.history[at:], data)
	copy(s.history, data[n:])
	if overflow := s.size + len(data) - capacity; overflow > 0 {
		s.head = (s.head + overflow) % capacity
		s.size = capacity
	} else {
		s.size += len(data)
	}
}

// Rebuild the exact AC suffix state once from bounded retained history.
// Earlier complete alignments were already reported; suppress them when
// replaying this chunk. No partially verified alignment has emitted hits.
func (s *literalSearchMachine) fallBack(data []byte, suppress int, emit func(uint32, int) bool) {
	s.fallback, s.state = true, 0
	for at := 0; at < s.size; at++ {
		s.state = s.index.step(s.state, s.byteAt(data, at))
		s.checks++
	}
	s.scanAC(data, suppress, emit)
}

func (s *literalSearchMachine) scanSkipped(data []byte, emit func(uint32, int) bool) {
	index := s.index.search
	end, total := s.size+s.next, s.size+len(data)
	work, limit := uint64(0), uint64(len(data))*8+64
	through := 0
	for end <= total {
		key := uint32(s.byteAt(data, end-1))
		work++
		if index.backend == LiteralBackendWuManber {
			key = literalBlockHash(s.byteAt(data, end-2), byte(key))
			work++
		}
		shift := int(index.shift[key])
		if index.backend == LiteralBackendWuManber && shift != 0 {
			end += shift
			continue
		}
		var matched [32]uint32
		count := 0
		candidate := uint32(1)
		if index.backend == LiteralBackendWuManber {
			candidate = index.heads[key]
		}
		for candidate != 0 {
			atom := &index.atoms[candidate-1]
			if end >= len(atom.value) {
				at := len(atom.value) - 1
				for ; at >= 0; at-- {
					if work >= limit {
						s.checks += work
						s.fallBack(data, through, emit)
						return
					}
					work++
					if atom.value[at] != s.byteAt(data, end-len(atom.value)+at) {
						break
					}
				}
				if at < 0 {
					matched[count], count = atom.node, count+1
				}
			}
			candidate = atom.next
		}
		through = end - s.size
		for at := 0; at < count; at++ {
			if emit != nil && !emit(matched[at], through) {
				s.checks += work
				s.stopped = true
				return
			}
		}
		if shift == 0 {
			shift = 1 // Preserve every overlapping hit.
		}
		end += shift
	}
	s.next = end - total
	s.checks += work
	s.retain(data)
}
