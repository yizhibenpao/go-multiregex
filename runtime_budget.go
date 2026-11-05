package acregexp

import "fmt"

type runtimeBudgetResource uint8

const (
	runtimePending runtimeBudgetResource = iota
	runtimeInput
	runtimeWorkspace
	runtimeDFA
	runtimeReplay
	runtimeCapture
	runtimeExecution
	runtimeCaptureInput
	runtimeBudgetResourceCount
)

var runtimeBudgetResourceNames = [...]string{
	"pending",
	"input",
	"workspace",
	"dfa",
	"replay",
	"capture",
	"execution",
	"capture-input",
}

// runtimeBudget meters retained per-scanner storage. It deliberately does not
// claim to measure Go heap, allocator metadata, GC state or process RSS.
type runtimeBudget struct {
	limit    int64
	used     int64
	peak     int64
	values   [runtimeBudgetResourceCount]int64
	exceeded bool
	resource string
}

func newRuntimeBudget(limit int64) *runtimeBudget {
	return &runtimeBudget{limit: limit}
}

func (b *runtimeBudget) updateScanner(values [runtimeBudgetResourceCount]int64) error {
	if b == nil {
		return nil
	}
	// CaptureScanner owns this component while its nested Program scanner
	// owns the remaining components.
	values[runtimeCapture] = b.values[runtimeCapture]
	values[runtimeCaptureInput] = b.values[runtimeCaptureInput]
	return b.update(values, "")
}

func (b *runtimeBudget) replace(resource runtimeBudgetResource, value int64) error {
	if b == nil {
		return nil
	}
	if resource >= runtimeBudgetResourceCount {
		return fmt.Errorf("%w: invalid runtime budget resource %d",
			ErrResourceLimit, resource)
	}
	values := b.values
	if value < 0 {
		value = 0
	}
	values[resource] = value
	oldValues, oldUsed, oldPeak := b.values, b.used, b.peak
	err := b.update(values, runtimeBudgetResourceNames[resource])
	if err != nil {
		// replace is used as a reservation before a backing slice grows.
		// Restore the committed accounting because the caller has not
		// performed that allocation yet, but retain the sticky diagnostic.
		b.values, b.used, b.peak = oldValues, oldUsed, oldPeak
		return err
	}
	return nil
}

func (b *runtimeBudget) update(values [runtimeBudgetResourceCount]int64, reason string) error {
	if b == nil {
		return nil
	}
	var used int64
	for _, value := range values {
		if value < 0 {
			value = 0
		}
		used = budgetAdd(used, value)
	}
	if b.limit > 0 && used > b.limit {
		if reason == "" {
			reason = largestRuntimeBudgetResource(values)
		}
		b.values = values
		b.used = used
		if used > b.peak {
			b.peak = used
		}
		b.exceeded = true
		b.resource = reason
		return fmt.Errorf("%w: runtime budget resource=%s used=%d limit=%d",
			ErrResourceLimit, reason, used, b.limit)
	}
	b.values = values
	b.used = used
	if used > b.peak {
		b.peak = used
	}
	return nil
}

func (b *runtimeBudget) reset() {
	if b == nil {
		return
	}
	limit := b.limit
	*b = runtimeBudget{limit: limit}
}

func (b *runtimeBudget) snapshot() (used, peak, limit int64, exceeded bool, resource string) {
	if b == nil {
		return 0, 0, 0, false, ""
	}
	return b.used, b.peak, b.limit, b.exceeded, b.resource
}

func largestRuntimeBudgetResource(values [runtimeBudgetResourceCount]int64) string {
	var resource runtimeBudgetResource
	for index := runtimeBudgetResource(1); index < runtimeBudgetResourceCount; index++ {
		if values[index] > values[resource] {
			resource = index
		}
	}
	return runtimeBudgetResourceNames[resource]
}

func retainedSliceBytes(capacity, elementBytes int64) int64 {
	return budgetBytesFor(capacity, elementBytes)
}

func (m *orderedMachine) runtimeUsage() (input, workspace, dfa, replay int64) {
	if m == nil {
		return 0, 0, 0, 0
	}
	input = retainedSliceBytes(int64(cap(m.buffer)), 1)
	workspace = 256
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.raw)), 32))
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.next)), 32))
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.closure)), 32))
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.stack)), 32))
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.seen)), 4))
	workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.gatedRoots)), 24))
	if m.prefix != nil {
		workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.prefix.bits)), 8))
		workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.prefix.epochs)), 8))
		workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.prefix.markEnds)), 8))
		workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.prefix.markEpoch)), 8))
		if m.prefix.search != nil {
			workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.prefix.search.history)), 1))
		}
	}
	if m.gate != nil {
		workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.gate.seen)), 8))
		if m.gate.search != nil {
			workspace = budgetAdd(workspace, retainedSliceBytes(int64(cap(m.gate.search.history)), 1))
		}
	}
	if m.cache != nil {
		dfa = m.cache.bytes
	}
	if m.replay != nil {
		replay = m.replay.bytes
	}
	return input, workspace, dfa, replay
}

func (rt *runtimeState) runtimeBytes() int64 {
	if rt == nil {
		return 0
	}
	total := int64(256)
	for _, set := range []*stateSet{rt.raw, rt.nextRaw, rt.closure} {
		total = budgetAdd(total, stateSetRuntimeBytes(set))
	}
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.queue)), 24))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.pendingUTF8)), 1))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.reported)), 1))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.emitted)), 4))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.comboMatched)), 1))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.comboSeen)), 4))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.comboCandidates)), 8))
	if rt.byteNFA != nil {
		total = budgetAdd(total, stateSetRuntimeBytes(rt.byteNFA.raw))
		total = budgetAdd(total, stateSetRuntimeBytes(rt.byteNFA.nextRaw))
		total = budgetAdd(total, stateSetRuntimeBytes(rt.byteNFA.closure))
		total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.byteNFA.queue)), 24))
		total = budgetAdd(total, retainedSliceBytes(int64(cap(rt.byteNFA.emitted)), 4))
	}
	return total
}

func stateSetRuntimeBytes(set *stateSet) int64 {
	if set == nil {
		return 0
	}
	total := int64(128)
	total = budgetAdd(total, retainedSliceBytes(int64(cap(set.states)), 8))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(set.seen)), 4))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(set.start)), 8))
	total = budgetAdd(total, int64(len(set.allStarts))*24)
	for _, starts := range set.allStarts {
		total = budgetAdd(total, retainedSliceBytes(int64(cap(starts)), 8))
	}
	return total
}

func (r *executionRuntime) runtimeBytes() int64 {
	if r == nil {
		return 0
	}
	var total int64
	total = budgetAdd(total, retainedSliceBytes(int64(cap(r.candidateStamps)), 4))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(r.candidateWork)), 8))
	total = budgetAdd(total, retainedSliceBytes(int64(cap(r.index.unknown)), 4))
	for _, indexes := range r.index.byByte {
		total = budgetAdd(total, retainedSliceBytes(int64(cap(indexes)), 4))
	}
	for _, shard := range r.shards {
		if shard.stream != nil {
			total = budgetAdd(total, shard.stream.rt.runtimeBytes())
		}
	}
	return total
}
