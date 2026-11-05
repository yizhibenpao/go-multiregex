package acregexp

// twoWayMaximalSuffix finds the lexicographically greatest suffix and its
// period, once in each alphabet order. Returning the larger cut gives the
// critical factorization used by Crochemore-Perrin Two-Way matching.
func twoWayMaximalSuffix(literal []byte, reverse bool) (cut, period int) {
	left, right, offset, period := -1, 0, 1, 1
	for right+offset < len(literal) {
		a, b := literal[right+offset], literal[left+offset]
		if a == b {
			if offset == period {
				right += period
				offset = 1
			} else {
				offset++
			}
		} else if (a < b) != reverse {
			right += offset
			offset = 1
			period = right - left
		} else {
			left, right = right, right+1
			offset, period = 1, 1
		}
	}
	return left + 1, period
}

func (p *literalSearchIndex) buildTwoWay() {
	literal := p.atoms[0].value
	p.cut, p.period = twoWayMaximalSuffix(literal, false)
	if cut, period := twoWayMaximalSuffix(literal, true); cut > p.cut {
		p.cut, p.period = cut, period
	}
	periodic := true
	for i := 0; i < p.cut; i++ {
		if literal[i] != literal[p.period+i] {
			periodic = false
			break
		}
	}
	p.remember = 0
	if periodic {
		p.remember = len(literal) - p.period
	} else {
		p.period = max(p.cut, len(literal)-p.cut) + 1
	}
	// Full-byte last-character skips are safe without a remembered prefix.
	// Do not discard periodic evidence merely to re-enter a skip loop.
	p.buildBMH()
	p.shift[literal[len(literal)-1]] = 0
}

// scanTwoWay keeps its alignment and periodic memory across chunks. Only
// complete windows are examined; the existing longest-literal-minus-one
// ring retains every byte needed by a window spanning two or more chunks.
func (s *literalSearchMachine) scanTwoWay(data []byte, emit func(uint32, int) bool) {
	index := s.index.search
	atom := &index.atoms[0]
	literal := atom.value
	end, total := s.size+s.next, s.size+len(data)
	for end <= total {
		if s.memory == 0 {
			s.checks++
			if shift := int(index.shift[s.byteAt(data, end-1)]); shift != 0 {
				end += shift
				continue
			}
		}
		start := end - len(literal)
		at := max(index.cut, s.memory)
		for at < len(literal) {
			s.checks++
			if literal[at] != s.byteAt(data, start+at) {
				break
			}
			at++
		}
		if at < len(literal) {
			end += at - index.cut + 1
			s.memory = 0
			continue
		}
		at = index.cut
		for at > s.memory {
			s.checks++
			if literal[at-1] != s.byteAt(data, start+at-1) {
				break
			}
			at--
		}
		if at <= s.memory && emit != nil && !emit(atom.node, end-s.size) {
			s.stopped = true
			return
		}
		end += index.period
		s.memory = index.remember
	}
	s.next = end - total
	s.retain(data)
}
