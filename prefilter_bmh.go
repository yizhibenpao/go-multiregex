package acregexp

func (p *literalSearchIndex) buildBMH() {
	literal := p.atoms[0].value
	for i := range p.shift {
		p.shift[i] = uint32(len(literal))
	}
	for i := 0; i < len(literal)-1; i++ {
		p.shift[literal[i]] = uint32(len(literal) - 1 - i)
	}
}
