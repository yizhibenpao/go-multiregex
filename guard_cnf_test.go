package acregexp

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func guardBits(a RuleAnalysis, bits uint64) bool {
	values := make([]bool, len(a.GuardNodes))
	for i, node := range a.GuardNodes {
		switch node.Op {
		case GuardTrue:
			values[i] = true
		case GuardAtom:
			values[i] = bits&(1<<node.Atom) != 0
		case GuardAnd:
			values[i] = values[node.Left] && values[node.Right]
		case GuardOr:
			values[i] = values[node.Left] || values[node.Right]
		}
	}
	return values[a.GuardRoot]
}

func cnfBits(clauses [][]uint32, bits uint64) bool {
	for _, clause := range clauses {
		present := false
		for _, atom := range clause {
			present = present || bits&(1<<atom) != 0
		}
		if !present {
			return false
		}
	}
	return true
}

func checkGuardCNF(t *testing.T, a RuleAnalysis, limits Limits, work int) {
	t.Helper()
	budget := literalProofBudget{left: work}
	buildGuardCNF(&a, limits, &budget)
	if a.GuardCNFWork > work || a.GuardCNFWork+budget.left != work {
		t.Fatalf("unbounded CNF work: %+v remaining=%d", a, budget.left)
	}
	maxClauses, maxMembers := limits.MaxGuardClauses, limits.MaxLiteralsPerClause
	if maxClauses == 0 {
		maxClauses = defaultMaxGuardClauses
	}
	if maxMembers == 0 {
		maxMembers = defaultMaxLiteralsPerClause
	}
	if len(a.GuardClauses) > maxClauses {
		t.Fatalf("clause cap exceeded: %+v", a)
	}
	for _, clause := range a.GuardClauses {
		if len(clause) == 0 || len(clause) > maxMembers {
			t.Fatalf("invalid clause: %v", clause)
		}
		for i, atom := range clause {
			if int(atom) >= len(a.GuardAtoms) || i > 0 && clause[i-1] >= atom {
				t.Fatalf("noncanonical clause: %v", clause)
			}
		}
	}
	for bits := uint64(0); bits < 1<<uint(len(a.GuardAtoms)); bits++ {
		original, weakened := guardBits(a, bits), cnfBits(a.GuardClauses, bits)
		if original && !weakened || !a.GuardCNFLimited && original != weakened {
			t.Fatalf("CNF strengthened/changed guard bits=%b original=%t cnf=%t analysis=%+v", bits, original, weakened, a)
		}
	}
}

func TestGuardCNFWeakening(t *testing.T) {
	for _, expr := range []string{`foo.*(bar|baz)`, `(foo.*bar|baz.*qux)`, `(ab|cd)(ef|gh)`,
		`(ab|cd)?ef`, `(?:ab|cd)*`, `(ab.*cd|ef.*gh)(ij|kl)`, `(?:ab|ab.*ab)`,
		`(?:a\Kbc|xy\Kz)`} {
		a, err := AnalyzeRule(Rule{Expr: expr}, ByteMode)
		if err != nil {
			t.Fatal(err)
		}
		for _, limits := range []Limits{
			{}, {MaxGuardClauses: 1}, {MaxLiteralsPerClause: 1},
			{MaxGuardClauses: 2, MaxLiteralsPerClause: 2},
		} {
			for _, work := range []int{0, 1, 4, 16, 64, 4096} {
				checkGuardCNF(t, a, limits, work)
			}
		}
	}
	// A|B cannot be approximated by A alone when the member cap is one.
	a, _ := AnalyzeRule(Rule{Expr: `foo|bar`}, ByteMode)
	budget := literalProofBudget{left: 4096}
	buildGuardCNF(&a, Limits{MaxLiteralsPerClause: 1}, &budget)
	if len(a.GuardClauses) != 0 || !a.GuardCNFLimited {
		t.Fatalf("OR lost a disjunct instead of its whole conjunct: %+v", a)
	}
}

func TestGuardBuilderRejectsBeforeRetainingOverBudgetData(t *testing.T) {
	literalBuilder := newGuardBuilderWithLimits(0, 2)
	if got := literalBuilder.atomID(Literal("abc")); got != 0 {
		t.Fatalf("over-budget literal id = %d, want 0", got)
	}
	if literalBuilder.err == nil {
		t.Fatal("over-budget literal did not record an error")
	}
	if len(literalBuilder.atoms) != 0 || literalBuilder.literalBytes != 0 {
		t.Fatalf("over-budget literal was retained: atoms=%d bytes=%d", len(literalBuilder.atoms), literalBuilder.literalBytes)
	}

	nodeBuilder := newGuardBuilderWithLimits(1, 0)
	if got := nodeBuilder.node(GuardNode{Op: GuardAtom}); got != 0 {
		t.Fatalf("over-budget node id = %d, want 0", got)
	}
	if nodeBuilder.err == nil {
		t.Fatal("over-budget node did not record an error")
	}
	if len(nodeBuilder.nodes) != 1 {
		t.Fatalf("over-budget node was retained: nodes=%d, want 1", len(nodeBuilder.nodes))
	}
}

func TestGuardClauseProduct(t *testing.T) {
	for _, tc := range []struct {
		expr        string
		literals    []string
		mode        InputMode
		window, end int
		want        LiteralProofStatus
	}{
		{`foo|bar`, []string{"foo", "bar"}, ByteMode, 3, 3, LiteralProven},
		{`(foo|bar).*z`, []string{"foo", "bar"}, ByteMode, 3, 3, LiteralProven},
		{`.*(foo|bar)`, []string{"foo", "bar"}, ByteMode, 4096, 0, LiteralUnproven},
		{`foo.*bar|baz.*qux`, []string{"foo", "baz"}, ByteMode, 3, 3, LiteralProven},
		{`foo.*bar|baz.*qux`, []string{"bar", "qux"}, ByteMode, 4096, 0, LiteralUnproven},
		{`a?bc|x?de`, []string{"bc", "de"}, ByteMode, 3, 3, LiteralProven},
		{`a?bc|x?de`, []string{"bc", "de"}, ByteMode, 2, 0, LiteralUnproven},
		{`aba|b|zz`, []string{"aba", "b", "zz"}, ByteMode, 3, 3, LiteralProven},
		{`ab|ca`, []string{"ab"}, ByteMode, 4, 0, LiteralUnproven},
		{`(?i:k)é|界`, []string{"é", "界"}, UTF8Mode, 6, 6, LiteralProven},
		{`(?i:k)|z`, []string{"k", "z"}, UTF8Mode, 6, 0, LiteralUnproven},
		{`a?\Kbc|x\Kde`, []string{"bc", "de"}, ByteMode, 3, 3, LiteralProven},
		{`\Rfoo|.\Kbar`, []string{"foo", "bar"}, ByteMode, 5, 5, LiteralProven},
		{`\xA9|\xFF`, []string{"\xa9", "\xff"}, ByteMode, 1, 1, LiteralProven},
		{`a|b`, []string{"a", ""}, ByteMode, 3, 0, LiteralUnproven},
		{`é|界`, []string{"\xa9", "界"}, UTF8Mode, 6, 0, LiteralUnproven},
		{`a|b`, nil, ByteMode, 3, 0, LiteralUnproven},
		{`a|b`, []string{"a", "b"}, ByteMode, 0, 0, LiteralUnproven},
	} {
		states, start, mode, err := proofNFA(tc.expr, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		var literals []Literal
		var atoms []uint32
		for _, literal := range tc.literals {
			atoms = append(atoms, uint32(len(literals)))
			literals = append(literals, Literal(literal))
		}
		budget := literalProofBudget{left: defaultMaxProofStates}
		got := proveGuardClause(states, start, atoms, literals, mode, &budget, tc.window)
		if got.Status != tc.want || got.MaxEnd != tc.end || got.Work > defaultMaxProofStates || got.States > got.Work {
			t.Fatalf("expr=%q literals=%q proof=%+v want=%v,%d", tc.expr, tc.literals, got, tc.want, tc.end)
		}
	}
	states, start, mode, _ := proofNFA(`(ab|ca){1,2}`, ByteMode)
	for _, work := range []int{0, 1, 2, 4, 8, 16, 32, 64, 128, 1024} {
		budget := literalProofBudget{left: work}
		proof := proveGuardClause(states, start, []uint32{0, 1}, []Literal{[]byte("ab"), []byte("ca")}, mode, &budget, 4)
		if proof.Work > work || proof.States > proof.Work || budget.left < 0 {
			t.Fatalf("work=%d proof=%+v left=%d", work, proof, budget.left)
		}
	}
}

func TestGuardClauseFiniteReference(t *testing.T) {
	for _, mode := range []InputMode{ByteMode, UTF8Mode} {
		letter := "c"
		if mode == UTF8Mode {
			letter = "é"
		}
		alphabet := []string{"a", "b", letter}
		var words, candidates []string
		var enumerate func(string, int)
		enumerate = func(word string, remaining int) {
			words = append(words, word)
			if word != "" && remaining >= 2 {
				candidates = append(candidates, word)
			}
			if remaining > 0 {
				for _, symbol := range alphabet {
					enumerate(word+symbol, remaining-1)
				}
			}
		}
		enumerate("", 4)
		for _, expression := range []string{"", `ab|ca`, `a?bc|ca?b`, `(?:ab|ca){1,2}`,
			`(?:a|bc)(?:ab|ca)`, `(?:ab|ca)?`} {
			expr := strings.ReplaceAll(expression, "c", letter)
			ref := regexp.MustCompile(`\A(?:` + expr + `)\z`)
			states, start, utfMode, err := proofNFA(expr, mode)
			if err != nil {
				t.Fatal(err)
			}
			var accepted []string
			for _, word := range words {
				if ref.MatchString(word) {
					accepted = append(accepted, word)
				}
			}
			for i, left := range candidates {
				for _, right := range candidates[i+1:] {
					want, worst := LiteralProven, 0
					for _, word := range accepted {
						first := len(word) + 1
						for _, literal := range []string{left, right} {
							if at := strings.Index(word, literal); at >= 0 && at+len(literal) < first {
								first = at + len(literal)
							}
						}
						if first > len(word) {
							want = LiteralUnproven
							break
						}
						if first > worst {
							worst = first
						}
					}
					budget := literalProofBudget{left: defaultMaxProofStates}
					got := proveGuardClause(states, start, []uint32{0, 1}, []Literal{[]byte(left), []byte(right)}, utfMode, &budget, 16)
					if got.Status != want || want == LiteralProven && (got.MaxEnd < worst || got.MaxEnd > 16) {
						t.Fatalf("mode=%d expr=%q clause=%q,%q got=%+v want=%v bound>=%d", mode, expr, left, right, got, want, worst)
					}
				}
			}
		}
	}
}

func FuzzGuardCNFWeakening(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5}, uint8(2), uint8(2), uint16(512))
	f.Add(bytes.Repeat([]byte{3, 7, 2}, 16), uint8(1), uint8(1), uint16(64))
	f.Fuzz(func(t *testing.T, operations []byte, clauses, members uint8, work uint16) {
		if len(operations) > 128 {
			return
		}
		b := newGuardBuilder()
		for i := 0; i < 6; i++ {
			b.node(GuardNode{Op: GuardAtom, Atom: b.atomID(Literal(fmt.Sprintf("word%d", i)))})
		}
		root := uint32(0)
		for i := 0; i+2 < len(operations); i += 3 {
			left, right := uint32(operations[i])%uint32(len(b.nodes)), uint32(operations[i+1])%uint32(len(b.nodes))
			if operations[i+2]&1 == 0 {
				root = b.and(left, right)
			} else {
				root = b.or(left, right)
			}
		}
		a := RuleAnalysis{GuardNodes: b.nodes, GuardAtoms: b.atoms, GuardRoot: root}
		checkGuardCNF(t, a, Limits{MaxGuardClauses: int(clauses)%8 + 1, MaxLiteralsPerClause: int(members)%6 + 1}, int(work)%2048)
	})
}

func FuzzGuardClauseProof(f *testing.F) {
	f.Add(`ab|ca`, []byte("ab"), []byte("ca"), []byte("ca"))
	f.Add(`a?bc|x?de`, []byte("bc"), []byte("de"), []byte("xde"))
	f.Add(`.*(é|界)`, []byte("é"), []byte("界"), []byte("aaé"))
	f.Fuzz(func(t *testing.T, expr string, left, right, data []byte) {
		if len(expr) > 128 || len(left) > 16 || len(right) > 16 || len(data) > 128 || !utf8.Valid(data) {
			return
		}
		ref, err := regexp.Compile(`\A(?:` + expr + `)\z`)
		if err != nil {
			return
		}
		states, start, mode, err := proofNFA(expr, UTF8Mode)
		if err != nil || len(states) > 1024 {
			return
		}
		for _, window := range []int{0, 64} {
			budget := literalProofBudget{left: 4096}
			proof := proveGuardUnion(states, start, []uint32{0, 1}, []Literal{left, right}, mode, &budget, window)
			if proof.Work > 4096 || proof.States > proof.Work || budget.left < 0 {
				t.Fatalf("unbounded proof: %+v", proof)
			}
			if proof.Status == LiteralProven && ref.Match(data) {
				found := false
				for _, literal := range [][]byte{left, right} {
					at := bytes.Index(data, literal)
					found = found || at >= 0 && (window == 0 || at+len(literal) <= proof.MaxEnd)
				}
				if !found || window > 0 && proof.MaxEnd > window || window == 0 && proof.MaxEnd != 0 {
					t.Fatalf("unsound union window=%d expr=%q literals=%q,%q data=%q proof=%+v", window, expr, left, right, data, proof)
				}
			}
		}
	})
}
