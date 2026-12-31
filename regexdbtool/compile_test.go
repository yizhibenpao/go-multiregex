package regexdbtool

import (
	"bytes"
	"testing"

	acregexp "github.com/yizhibenpao/go-multiregex"
)

func TestParseAndCompile(t *testing.T) {
	data := []byte("# comment\n1:foo:bar\n2:(?i)baz\n")
	serialized, info, err := CompileReader(bytes.NewReader(data), Options{
		Flags: acregexp.FlagDotAll,
		Mode:  acregexp.ModeBlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Expressions != 2 || len(serialized) == 0 {
		t.Fatalf("info=%+v serialized=%d", info, len(serialized))
	}
	db, err := acregexp.Deserialize(serialized)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint32
	if err := db.Scan([]byte("foo:bar baz"), func(match acregexp.Match) error {
		got = append(got, match.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("matches=%v", got)
	}
}

func TestParseRejectsMalformedRule(t *testing.T) {
	if _, err := Parse(bytes.NewBufferString("not-a-rule\n")); err == nil {
		t.Fatal("malformed rule accepted")
	}
}
