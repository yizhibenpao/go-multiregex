package acregexp

import "fmt"

const maxBudgetBytes = int64(^uint64(0) >> 1)

func budgetBytesFor(count, unit int64) int64 {
	if count <= 0 || unit <= 0 {
		return 0
	}
	if uint64(count) > uint64(maxBudgetBytes)/uint64(unit) {
		return maxBudgetBytes
	}
	return count * unit
}

func budgetAdd(total, value int64) int64 {
	if value <= 0 {
		return total
	}
	if total >= maxBudgetBytes-value {
		return maxBudgetBytes
	}
	return total + value
}

func populateExecutionPlanBudget(
	plan *ExecutionPlan,
	rules []Rule,
	analyses []RuleAnalysis,
	db *Database,
	sources []executionShardSource,
	ordered *orderedProgram,
	orderedFallbacks []*orderedProgram,
) {
	if plan == nil {
		return
	}
	nfaBytes := budgetBytesFor(int64(plan.EstimatedNFAStates), 96)
	metadataBytes := budgetBytesFor(int64(len(rules)), 512)
	metadataBytes = budgetAdd(metadataBytes, budgetBytesFor(int64(len(analyses)), 768))
	shardBytes := budgetBytesFor(int64(plan.ShardCount), 256)
	acBytes := plan.EstimatedACBytes
	if db != nil {
		acBytes = budgetAdd(acBytes, estimateACBytes(db.ac))
		nfaBytes = budgetAdd(nfaBytes, budgetBytesFor(int64(len(db.states)), 96))
		metadataBytes = budgetAdd(metadataBytes, budgetBytesFor(int64(len(db.patterns)), 192))
	}
	for _, source := range sources {
		if source.db == nil {
			continue
		}
		shardBytes = budgetAdd(shardBytes, budgetBytesFor(int64(len(source.db.states)), 96))
		shardBytes = budgetAdd(shardBytes, estimateACBytes(source.db.ac))
		shardBytes = budgetAdd(shardBytes, budgetBytesFor(int64(len(source.db.patterns)), 192))
	}
	indexBytes := int64(0)
	addOrdered := func(program *orderedProgram, indexes bool) {
		if program == nil {
			return
		}
		nfaBytes = budgetAdd(nfaBytes, budgetBytesFor(int64(len(program.states)), 96))
		indexBytes = budgetAdd(indexBytes, budgetBytesFor(int64(len(program.starts)), 16))
		indexBytes = budgetAdd(indexBytes, budgetBytesFor(int64(len(program.ruleStarts)), 8))
		indexBytes = budgetAdd(indexBytes, budgetBytesFor(int64(len(program.startRules)), 8))
		if !indexes {
			return
		}
		if program.prefix != nil {
			indexBytes = budgetAdd(indexBytes, program.prefix.bytes)
		}
		if program.gate != nil {
			indexBytes = budgetAdd(indexBytes, program.gate.bytes)
		}
		if program.first != nil {
			indexBytes = budgetAdd(indexBytes, program.first.bytes)
		}
		if program.candidates != nil {
			indexBytes = budgetAdd(indexBytes, program.candidates.bytes)
		}
		if program.rootPrefix != nil {
			indexBytes = budgetAdd(indexBytes, program.rootPrefix.bytes)
		}
	}
	addOrdered(ordered, true)
	for _, orderedFallback := range orderedFallbacks {
		addOrdered(orderedFallback, true)
	}
	total := int64(4096)
	total = budgetAdd(total, nfaBytes)
	total = budgetAdd(total, acBytes)
	total = budgetAdd(total, indexBytes)
	total = budgetAdd(total, metadataBytes)
	total = budgetAdd(total, shardBytes)
	plan.EstimatedNFABytes = nfaBytes
	plan.EstimatedIndexBytes = indexBytes
	plan.EstimatedMetadataBytes = metadataBytes
	plan.EstimatedShardBytes = shardBytes
	plan.EstimatedProgramBytes = total
}

func largestBudgetRuleID(plan ExecutionPlan) uint32 {
	var selected RuleComplexity
	for index, rule := range plan.Rules {
		if index == 0 ||
			rule.NFAStates > selected.NFAStates ||
			rule.NFAStates == selected.NFAStates && rule.RuleID < selected.RuleID {
			selected = rule
		}
	}
	return selected.RuleID
}

func checkProgramByteBudget(plan ExecutionPlan) error {
	if plan.MaxProgramBytes <= 0 ||
		plan.EstimatedProgramBytes <= plan.MaxProgramBytes {
		return nil
	}
	ruleID := largestBudgetRuleID(plan)
	return fmt.Errorf("%w: Program estimated bytes %d exceed MaxTotalBytes=%d (rule %d has the largest NFA estimate)",
		ErrResourceLimit, plan.EstimatedProgramBytes,
		plan.MaxProgramBytes, ruleID)
}
