package acregexp

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func blockAOTProtocolFile(t testing.TB, root, relative, want string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		t.Fatalf("protocol artifact identity differs: %s sha256=%x", relative, sum)
	}
	return data
}

func blockAOTPackReader(t testing.TB, data []byte, magic string, count int) *bytes.Reader {
	t.Helper()
	r := bytes.NewReader(data)
	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil || string(header) != magic {
		t.Fatal("invalid protocol magic")
	}
	if got := blockAOTReadU32(t, r); int(got) != count {
		t.Fatalf("protocol count=%d want=%d", got, count)
	}
	return r
}

func blockAOTReadU32(t testing.TB, r *bytes.Reader) uint32 {
	t.Helper()
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func blockAOTReadBytes(t testing.TB, r *bytes.Reader) []byte {
	t.Helper()
	n := blockAOTReadU32(t, r)
	if uint64(n) > uint64(r.Len()) {
		t.Fatal("truncated protocol record")
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		t.Fatal(err)
	}
	return data
}

func blockAOTPlanDigest(p *BlockAOTPlan) string {
	h := sha256.New()
	// Diagnostic memory-table identity only. This is not a plan-file format,
	// loader, trusted binding, or modification of Database serialization.
	_, _ = h.Write(p.class[:])
	var n [8]byte
	for _, value := range []int{p.classCount, int(p.start), int(p.hit), len(p.eof)} {
		binary.LittleEndian.PutUint64(n[:], uint64(value))
		_, _ = h.Write(n[:])
	}
	for _, value := range p.next {
		binary.LittleEndian.PutUint16(n[:2], value)
		_, _ = h.Write(n[:2])
	}
	for _, value := range p.eof {
		n[0] = 0
		if value {
			n[0] = 1
		}
		_, _ = h.Write(n[:1])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestBlockAOTProtocolDifferential(t *testing.T) {
	root := os.Getenv("ASKY_P1_PROTOCOL")
	if root == "" {
		t.Skip("ASKY_P1_PROTOCOL is not set; frozen P0/H0 experiment is opt-in")
	}
	blockAOTProtocolFile(t, root, "protocol.json", "1745a98934919745422470eba0a2d773508f04b31780cb8811c32a1b5faa4e07")
	blockAOTProtocolFile(t, root, "artifact-receipt.json", "352238e4c63f40432abd15a3bfba45a592c63b88583f0b6037ec93aeb83e4781")
	rulePack := blockAOTProtocolFile(t, root, "inputs/rules.pack", "4e1bb77fb4af8a3c0f98af0f0ca495e7b548c1dd077048120c99591238033d03")
	corpusPack := blockAOTProtocolFile(t, root, "inputs/tool-validation.pack", "e343866d6f081555890dba393ea053bbfc17edea27a5307a36f452844c281fd4")
	h0 := blockAOTProtocolFile(t, root, "out/h0-local-som.jsonl", "427b3c74758e40def2ce7b3e1c6baddb8f8c311908f43457b1600afd020d4bab")
	blockAOTProtocolFile(t, root, "out/h0-local-bool.jsonl", "427b3c74758e40def2ce7b3e1c6baddb8f8c311908f43457b1600afd020d4bab")
	r := blockAOTPackReader(t, rulePack, "ASKYRUL1", 830)
	var expressions []Expression
	for i := 0; i < 830; i++ {
		id, flags := blockAOTReadU32(t, r), blockAOTReadU32(t, r)
		expressions = append(expressions, Expression{ID: id, Flags: Flags(flags), Pattern: string(blockAOTReadBytes(t, r))})
	}
	if r.Len() != 0 {
		t.Fatal("trailing rule bytes")
	}
	r = blockAOTPackReader(t, corpusPack, "ASKYCOR1", 9933)
	var corpus [][]byte
	for i := 0; i < 9933; i++ {
		corpus = append(corpus, blockAOTReadBytes(t, r))
	}
	if r.Len() != 0 {
		t.Fatal("trailing corpus bytes")
	}
	type result struct {
		Index int     `json:"index"`
		Bytes int     `json:"bytes"`
		Match bool    `json:"match"`
		Error *string `json:"error"`
	}
	var expected []result
	scanner := bufio.NewScanner(bytes.NewReader(h0))
	for scanner.Scan() {
		var row result
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		expected = append(expected, row)
	}
	if scanner.Err() != nil || len(expected) != len(corpus) {
		t.Fatal("H0 output is incomplete")
	}
	for _, som := range []bool{true, false} {
		name := "bool"
		if som {
			name = "som"
		}
		t.Run(name, func(t *testing.T) {
			local := append([]Expression(nil), expressions...)
			if !som {
				for i := range local {
					local[i].Flags &^= FlagSOMLeftmost
				}
			}
			db := blockAOTTestDatabase(t, local)
			if som {
				data, err := db.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(data)
				if hex.EncodeToString(sum[:]) != "d8ded216cffad41d627742b779935cf8a6799d572cd02e9c29aab02d20a9be83" {
					t.Fatalf("SOM source recompile does not reproduce frozen v8 database: %x", sum)
				}
			}
			p, report := blockAOTTestPlan(t, db, BlockAOTOptions{})
			scratch, err := AllocateScratch(db)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			encoder := json.NewEncoder(&output)
			hits := 0
			for index, input := range corpus {
				want := expected[index]
				if want.Index != index || want.Bytes != len(input) || want.Error != nil {
					t.Fatalf("H0 contract differs at index %d", index)
				}
				got := p.Any(input)
				if got != want.Match || p.AnyString(string(input)) != want.Match {
					t.Fatalf("kernel/H0 boolean differs at index %d", index)
				}
				g0, err := db.AnyString(string(input), scratch)
				if err != nil || g0 != got {
					t.Fatalf("G0 string differs at index %d: %v", index, err)
				}
				g0, err = db.Any(input, scratch)
				if err != nil || g0 != got {
					t.Fatalf("G0 bytes differs at index %d: %v", index, err)
				}
				scan := false
				err = db.ScanWithScratch(scratch, input, func(Match) error { scan = true; return ErrScanTerminated })
				if err != nil && !errors.Is(err, ErrScanTerminated) || scan != got {
					t.Fatalf("G0 first visible Scan differs at index %d: %v", index, err)
				}
				g0, err = db.AnyString(string(input), scratch)
				if err != nil || g0 != got {
					t.Fatalf("G0 scratch reuse differs at index %d: %v", index, err)
				}
				if got {
					hits++
				}
				if err := encoder.Encode(result{Index: index, Bytes: len(input), Match: got}); err != nil {
					t.Fatal(err)
				}
			}
			if hits != 94 {
				t.Fatalf("protocol hit total=%d", hits)
			}
			if dir := os.Getenv("ASKY_P1_EVIDENCE"); dir != "" {
				if err := os.WriteFile(filepath.Join(dir, "p1-kernel-"+name+".jsonl"), output.Bytes(), 0600); err != nil {
					t.Fatal(err)
				}
				identity, err := json.MarshalIndent(struct {
					Backend            string
					AttachedToDatabase bool
					OwnSIMD            bool
					GOOS               string
					GOARCH             string
					GoVersion          string
					GOMAXPROCS         int
					SOM                bool
					Rules              int
					Rows               int
					Hits               int
					PlanSHA256         string
					Report             BlockAOTReport
				}{"P1 independent BlockAOTPlan kernel; not formal G1", false, false, runtime.GOOS, runtime.GOARCH, runtime.Version(),
					runtime.GOMAXPROCS(0), som, len(local), len(corpus), hits, blockAOTPlanDigest(p), report}, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "p1-kernel-"+name+"-identity.json"), identity, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("P1 independent kernel (not attached G1): rules=%d rows=%d matches=%d differences=0 som=%v plan_sha256=%s",
				len(local), len(corpus), hits, som, blockAOTPlanDigest(p))
		})
	}
}
