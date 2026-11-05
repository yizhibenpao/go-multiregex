package acregexp

import "fmt"

const defaultMaxReplayBytes = 64 << 20

// A pending match discards lower-priority paths. Until that match is replaced,
// every remaining raw thread belongs to a higher-priority continuation. If all
// of those continuations die, their (state, input-position) pairs cannot accept
// on the supplied suffix. Only then may a later non-overlap search prune them.
//
// Pending evidence is NOT a visited-set optimization: an intervening acceptance
// invalidates it. Positions are absolute, so assertions see the same context.
// Reported-start resets do not affect future acceptance or queue precedence;
// length-constrained semantics are excluded. Mixed-mode continuations use the
// future byte position at which a delayed state is ready.
type replayMemo struct {
	pending map[uint64]*replayPage
	dead    map[uint64]*replayPage
	free    []*replayPage
	floor   uint64
	limit   int64
	bytes   int64
	pages   int
	hits    uint64
}

// Each page covers 64 byte offsets. Sparse state bitmaps avoid a dense
// input-length × NFA-size allocation. Pages/maps are reused rather than
// allocating one object per input byte.
type replayPage struct {
	bits       map[int]uint64
	positions  uint64
	maxEntries int
}

func (p *replayPage) contains(state int, pos uint64) bool {
	return p != nil && p.bits[state]&(uint64(1)<<(pos&63)) != 0
}

func newReplayMemo(limit int64) *replayMemo {
	if limit == 0 {
		limit = defaultMaxReplayBytes
	}
	return &replayMemo{limit: limit}
}

func (r *replayMemo) reset(limit int64) {
	if limit == 0 {
		limit = defaultMaxReplayBytes
	}
	*r = replayMemo{limit: limit}
}

func (r *replayMemo) exhausted() error {
	return fmt.Errorf("%w: ordered failure proofs exceed MaxReplayBytes=%d", ErrResourceLimit, r.limit)
}

func (r *replayMemo) acquire() (*replayPage, error) {
	if len(r.free) != 0 {
		index := len(r.free) - 1
		page := r.free[index]
		r.free[index] = nil
		r.free = r.free[:index]
		for state := range page.bits {
			delete(page.bits, state)
		}
		page.positions = 0
		return page, nil
	}
	// Charge the page, map headers/buckets, top-level map slots and free-list
	// storage conservatively. Per-state bucket capacity is charged below.
	const pageBytes = 512
	if pageBytes > r.limit-r.bytes {
		return nil, r.exhausted()
	}
	page := &replayPage{bits: make(map[int]uint64)}
	r.bytes += pageBytes
	r.pages++
	return page, nil
}

func (r *replayMemo) add(page *replayPage, state int, positions uint64) error {
	if page.bits[state] == 0 && len(page.bits) == page.maxEntries {
		// Retain the high-water charge when a pooled map is cleared.
		const entryBytes = 64
		if entryBytes > r.limit-r.bytes {
			return r.exhausted()
		}
		page.maxEntries++
		r.bytes += entryBytes
	}
	page.bits[state] |= positions
	page.positions |= positions
	return nil
}

func (r *replayMemo) at(pos uint64) *replayPage {
	page := r.dead[pos>>6]
	if page == nil || page.positions&(uint64(1)<<(pos&63)) == 0 {
		return nil
	}
	return page
}

func (r *replayMemo) record(pos uint64, raw []orderedThread) error {
	if len(raw) == 0 {
		return nil
	}
	for _, thread := range raw {
		at := pos + uint64(thread.delay)
		block, bit := at>>6, uint64(1)<<(at&63)
		if r.dead[block].contains(thread.state, at) {
			continue
		}
		page := r.pending[block]
		if page == nil {
			var err error
			if page, err = r.acquire(); err != nil {
				return err
			}
			if r.pending == nil {
				r.pending = make(map[uint64]*replayPage)
			}
			r.pending[block] = page
		}
		if err := r.add(page, thread.state, bit); err != nil {
			return err
		}
	}
	return nil
}

func (r *replayMemo) discardPending() {
	if len(r.pending) == 0 {
		return
	}
	for block, page := range r.pending {
		delete(r.pending, block)
		r.free = append(r.free, page)
	}
}

func (r *replayMemo) confirm() error {
	if len(r.pending) == 0 {
		return nil
	}
	for block, page := range r.pending {
		existing := r.dead[block]
		if existing == nil {
			if r.dead == nil {
				r.dead = make(map[uint64]*replayPage)
			}
			r.dead[block] = page
		} else {
			for state, positions := range page.bits {
				if err := r.add(existing, state, positions); err != nil {
					return err
				}
			}
			r.free = append(r.free, page)
		}
		delete(r.pending, block)
	}
	return nil
}

// Non-overlap cursors only advance. Reclaim completed pages without walking
// the entire retained suffix after every match.
func (r *replayMemo) advance(pos uint64) {
	before := pos >> 6
	for r.floor < before {
		if page := r.dead[r.floor]; page != nil {
			delete(r.dead, r.floor)
			r.free = append(r.free, page)
		}
		r.floor++
	}
}

// Reverse unconditional reachability is linear in the IR size. Start reset
// changes a tag but cannot fail; context-dependent assertions remain excluded.
func unconditionalAccept(states []nfaState) []bool {
	unconditional := func(state nfaState) bool {
		return state.Kind == stateEpsilon || state.Kind == stateAssert && state.Assert == assertResetStart
	}
	accepts := make([]bool, len(states))
	heads := make([]int, len(states))
	var count int
	for _, state := range states {
		if unconditional(state) {
			if state.Out1 >= 0 {
				count++
			}
			if state.Out2 >= 0 {
				count++
			}
		}
	}
	parents, next := make([]int, 0, count), make([]int, 0, count)
	queue := make([]int, 0, len(states))
	for index, state := range states {
		if state.Kind == stateMatch {
			accepts[index] = true
			queue = append(queue, index)
		}
		if !unconditional(state) {
			continue
		}
		for _, target := range [2]int{state.Out1, state.Out2} {
			if target >= 0 {
				parents = append(parents, index)
				next = append(next, heads[target])
				heads[target] = len(parents)
			}
		}
	}
	for index := 0; index < len(queue); index++ {
		for edge := heads[queue[index]]; edge != 0; edge = next[edge-1] {
			parent := parents[edge-1]
			if !accepts[parent] {
				accepts[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return accepts
}
