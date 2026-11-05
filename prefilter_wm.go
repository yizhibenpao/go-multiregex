package acregexp

func literalBlockHash(left, right byte) uint32 {
	// Mix the complete block before truncating. Low-byte XOR aliases common
	// repeated pairs such as xx and 00 and defeats the negative-input skips.
	return ((uint32(left)<<8 | uint32(right)) * 0x9e3779b1) >> 24
}

// Suffix-align the shared window rather than truncating pattern prefixes.
// All hits then have the current end offset, including variable-length atoms.
// Hash collisions take the minimum shift and only add verification work.
func (p *literalSearchIndex) buildWuManber() {
	if p.span > 32 {
		p.span = 32
	}
	for i := range p.shift {
		p.shift[i] = uint32(p.span - 1)
	}
	for i := range p.atoms {
		atom := &p.atoms[i]
		tail := atom.value[len(atom.value)-p.span:]
		for at := 1; at < len(tail); at++ {
			key := literalBlockHash(tail[at-1], tail[at])
			shift := uint32(len(tail) - 1 - at)
			if shift < p.shift[key] {
				p.shift[key] = shift
			}
		}
		key := literalBlockHash(tail[len(tail)-2], tail[len(tail)-1])
		atom.next, p.heads[key] = p.heads[key], uint32(i+1)
	}
}
