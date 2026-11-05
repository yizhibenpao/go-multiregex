# Pinned uap-core regression data

Source repository: `ua-parser/uap-core`, commit
`73e7340c3ed8055051607b296bf46ead7aa5f19e` (committed 2026-08-24).
The unmodified upstream copyright/license notice is in `LICENSE`; the full
Apache License 2.0 is in `APACHE-2.0.txt`.

```text
https://github.com/ua-parser/uap-core/tree/73e7340c3ed8055051607b296bf46ead7aa5f19e
```

`corpus.json` retains all 1,270 source patterns, flags, order, and all 18,213
original user-agent strings, including duplicates, three non-ASCII inputs,
and 46 inputs with no match. It does not trim, normalize, simplify, or remove
source expressions. YAML decoding preserves their actual scalar values;
comments and UA family/version replacement metadata are not engine inputs.
The only flag translation is `regex_flag: i` to scoped `(?i:expression)`.
IDs are one-based within each source group; Priority is zero-based source order.

| Group | Rules | Original inputs | Reference matches |
| --- | ---: | ---: | ---: |
| user_agent_parsers | 433 | 1,601 | 2,562 |
| os_parsers | 204 | 483 | 615 |
| device_parsers | 633 | 16,129 | 22,066 |

The reference is the plan API's earliest-origin, source-priority,
leftmost-first non-overlap policy, executed independently by Go `regexp`
1.24.3 in UTF-8 mode. It is **not** the UA parser's first-matching-pattern
classification or replacement policy, nor Hyperscan's all-endpoint policy.
All expected intervals use original, half-open byte offsets.

Fixture SHA256:

```text
e04deb0da5e41378decbbc1e83d585695824ff98e79188d028b57242f7df360f
```

## Reproduce without writing the checked-in fixture

Run from the `go-multiregex` module directory. Python/PyYAML is only needed for
regeneration; ordinary Go tests are entirely offline and add no dependency.
The recorded generator used Python 3.13.14 and PyYAML 6.0.3, explicitly the
Python `SafeLoader`, not `CLoader`. The Go reference uses only the Go standard
library and does not import this engine.

```powershell
$commit = '73e7340c3ed8055051607b296bf46ead7aa5f19e'
$source = Join-Path $env:TEMP ('uap-core-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $source | Out-Null
foreach ($file in @('regexes.yaml','tests/test_ua.yaml','tests/test_os.yaml','tests/test_device.yaml')) {
    Invoke-WebRequest "https://raw.githubusercontent.com/ua-parser/uap-core/$commit/$file" -OutFile (Join-Path $source ([IO.Path]::GetFileName($file)))
}
python ./testdata/uap-core/extract.py $source "$source/source.json"
go test ./testdata/uap-core/generate -count=1
go run ./testdata/uap-core/generate "$source/source.json" "$source/corpus.json"
if ((Get-FileHash "$source/corpus.json" -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'e04deb0da5e41378decbbc1e83d585695824ff98e79188d028b57242f7df360f') { throw 'reference drift' }
```

The extractor checks all four original source hashes. The generator first
uses a capture-free Go AST serialization to obtain whole-match intervals;
captures cannot change this source's language because there are no backrefs.
For each interval it finds the first source rule accepting at that origin.
A rule whose first occurrence precedes the selected origin is confirmed
with a fixed-rune prefix anchored at original input start, **not a slice**;
anchors and word boundaries therefore retain their original context.
Only these necessary confirmations are compiled, not an unbounded origin
cache. The generator's context tests compare against an independently
constructed, fully captured Go alternation, including non-overlap replay,
anchors, empty matches, Unicode and boundaries.

`TestUAPCoreSmoke` independently recomputes selected original vectors using
the existing fully captured Go alternation. The complete opt-in gate checks
all source inputs against the frozen reference. Neither gate compares only
counts or treats prefilter-off execution as an independent language oracle.
All frozen original inputs lack a final LF; the loader asserts this because
Go's strict-EOF `$` differs from this engine's before-final-LF behavior.
Mutated final-LF inputs are retained but use optimizer equivalence only;
explicit endpoint tests cover the engine's `$` and `\Z` newline contract.
See the package tests under `testdata/uap-core` for exact configurations and limitations.
