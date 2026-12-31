package acregexp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func blockAOTPerexDatabase(t testing.TB) *Database {
	t.Helper()
	file := os.Getenv("ASKY_P1_PEREX")
	if file == "" {
		t.Skip("ASKY_P1_PEREX is not set; frozen perex experiment is opt-in")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != "d8ded216cffad41d627742b779935cf8a6799d572cd02e9c29aab02d20a9be83" {
		t.Fatalf("perex snapshot identity differs: %x", sum)
	}
	db, err := Deserialize(data)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestBlockAOTPerexScale(t *testing.T) {
	db := blockAOTPerexDatabase(t)
	started := time.Now()
	p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
	elapsed := time.Since(started)
	t.Logf("compile=%s paths=%d candidates=%d witnesses=%d sources=%v covered=%d remaining=%d graph=%d/%d classes=%d raw=%d minimized=%d rounds=%d EOF=%d table=%d work=%d bytes=%d",
		elapsed, len(r.Paths), r.Candidates, len(r.Witnesses), r.WitnessSourceIDs, len(r.CoveredIDs), len(r.RemainingIDs), r.GraphStarts, r.GraphStates,
		r.ByteClasses, r.DFAStates, r.MinimizedStates, r.MinimizationRounds, r.EOFStates, r.TableBytes, r.Work, r.ReservedBytes)
	wantRemaining := []uint32{10, 26, 31, 126, 166, 191, 192, 193, 194, 195, 196, 197, 256, 257, 258, 360, 365, 387, 398, 399, 404, 455, 514, 572, 586, 588, 589, 594, 599, 611, 657, 658, 694, 722, 723, 732, 733, 735, 777, 778, 779}
	if len(r.CoveredIDs) != 788 || !reflect.DeepEqual(r.RemainingIDs, wantRemaining) {
		t.Errorf("coverage differs: covered=%d remaining=%v", len(r.CoveredIDs), r.RemainingIDs)
	}
	if r.GraphStarts != 44 || r.GraphStates != 1008 || r.ByteClasses != 77 || r.DFAStates != 2760 || r.MinimizedStates != 859 ||
		!slices.Equal(r.WitnessSourceIDs, []uint32{57, 437}) {
		t.Errorf("automatic graph/table size differs (see report)")
	}
	g, raw, rebuilt := blockAOTTestRebuild(t, db, &r)
	blockAOTAssertRawOracle(t, db, g, raw)
	blockAOTAssertEquivalent(t, p, rebuilt)
	blockAOTAssertReverseCoverage(t, db, &r)
	stateSamples := blockAOTCheckStateInputs(t, db, p)
	reference := blockAOTPerexReference(t, db)
	refGraph, refRaw, refPlan := blockAOTTestRebuild(t, db, &reference)
	if len(refGraph.starts) != 46 || len(refGraph.states) != 1004 || len(refRaw.reps) != 77 ||
		len(refRaw.eof) != 2942 || len(refPlan.eof) != 859 {
		t.Fatalf("reference size: graph=%d/%d classes=%d raw=%d minimized=%d", len(refGraph.starts), len(refGraph.states),
			len(refRaw.reps), len(refRaw.eof), len(refPlan.eof))
	}
	if !slices.Equal(reference.CoveredIDs, r.CoveredIDs) || !slices.Equal(reference.RemainingIDs, r.RemainingIDs) {
		t.Fatal("reference coverage ID sets differ from automatic proof")
	}
	blockAOTAssertRawOracle(t, db, refGraph, refRaw)
	pairs := blockAOTAssertEquivalent(t, p, refPlan)
	t.Logf("reference: sources=%v graph=%d/%d raw=%d minimized=%d classes=%d", reference.WitnessSourceIDs,
		len(refGraph.starts), len(refGraph.states), len(refRaw.eof), len(refPlan.eof), len(refRaw.reps))
	inputs := []string{"", "8.1", "1x2", "7.a", "123456", "1234567", "libcryptopp.so.", ".zlib-ng", "x509", "X509", ",.,.1-2", "OpenJDK 64-Bit Server VM (17+35)", "\x00\xff", "\n", "\r\n"}
	for _, length := range []int{15, 16, 17, 31, 32, 33, 63, 64, 65, 512, 4096} {
		for _, hit := range []string{"8.1", "1234567", "libcryptopp.so.", ".zlib-ng", "x509", ",.,.1-2"} {
			fill := strings.Repeat("!", length)
			inputs = append(inputs, hit+fill, fill[:length/2]+hit+fill[length/2:], fill+hit, fill+hit+"\r\n", fill+"\n"+hit)
		}
	}
	rng := rand.New(rand.NewSource(20261231))
	for i := 0; i < 5000; i++ {
		data := make([]byte, rng.Intn(96))
		for j := range data {
			data[j] = byte(rng.Intn(256))
		}
		inputs = append(inputs, string(data))
	}
	blockAOTCheck(t, db, p, inputs, true)
	if dir := os.Getenv("ASKY_P1_EVIDENCE"); dir != "" {
		data, err := json.MarshalIndent(struct {
			CompileNS       int64
			Samples         int
			StateSamples    int
			EquivalentPairs int
			Reference       BlockAOTReport
			Report          BlockAOTReport
		}{elapsed.Nanoseconds(), len(inputs), stateSamples, pairs, reference, r}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "perex-validated-report.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// These IDs are exclusively the documented reference experiment. Production
// discovery receives neither this allowlist nor any numeric byte predicates.
func blockAOTPerexReference(t *testing.T, db *Database) BlockAOTReport {
	t.Helper()
	o, b := blockAOTTestBudget(t)
	roots, predicates, ok := blockAOTValidate(db, o, b)
	if !ok {
		t.Fatal("reference source validation")
	}
	discoveryRoots := slices.Clone(roots)
	for pattern := range discoveryRoots {
		if !slices.Contains([]uint32{6, 471, 508, 437}, db.patterns[pattern].ID) {
			discoveryRoots[pattern] = -1
		}
	}
	var r BlockAOTReport
	r.Witnesses = blockAOTDiscover(db, discoveryRoots, predicates, o, b, &r)
	if len(r.Witnesses) != 2 || !blockAOTVerifyWitnessesBudget(db, &r, b) {
		t.Fatalf("reference certificate: witnesses=%d %v %s", len(r.Witnesses), b.err, b.reason)
	}
	witness := blockAOTBuildWitnessDFA(r.Witnesses, predicates, o, b)
	if witness == nil {
		t.Fatalf("reference witness: %v %s", b.err, b.reason)
	}
	for pattern, root := range roots {
		if root < 0 {
			continue
		}
		proof := blockAOTProve(db, root, pattern, predicates, witness, o, b)
		if b.err != nil || b.reason != "" || proof.Reason == "local product state/work budget; rule retained" {
			t.Fatalf("reference proof: %v %s %s", b.err, b.reason, proof.Reason)
		}
		r.Coverage = append(r.Coverage, proof)
		if proof.Covered {
			r.CoveredIDs = append(r.CoveredIDs, proof.PatternID)
		} else {
			r.RemainingIDs = append(r.RemainingIDs, proof.PatternID)
		}
	}
	sources := make([]bool, len(db.patterns))
	for _, w := range r.Witnesses {
		if !blockAOTSources(w.Proof, r.Merges, r.Paths, db, sources, b) {
			t.Fatalf("reference sources: %v %s", b.err, b.reason)
		}
	}
	for pattern, yes := range sources {
		if yes {
			r.WitnessSourceIDs = append(r.WitnessSourceIDs, db.patterns[pattern].ID)
		}
	}
	return r
}
