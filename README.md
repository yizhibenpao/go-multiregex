# go-multiregex

**Pure-Go multi-pattern regular-expression engine for Go.**

`go-multiregex` is a standalone, architecture-independent library for compiling
and scanning many expressions at once. It is designed for high-throughput
component detection, content inspection, protocol analysis, and other workloads
that need one reusable matcher instead of repeatedly running one regexp at a
time.

The implementation is pure Go: it uses no cgo, C compiler, or external C
library. The public package name is `acregexp` for source compatibility with the
original implementation.

## Highlights

- Compile literal patterns into a shared Aho-Corasick automaton.
- Compile general regular expressions into a shared Thompson-NFA runtime.
- Support block, streaming, and vectored input.
- Share immutable compiled databases safely between goroutines.
- Reuse `Scratch` and stream state on allocation-sensitive paths.
- Report ordinary matches, captures, ordered non-overlapping matches, and
  logical combinations.
- Serialize and validate databases, programs, and open stream state with
  architecture-independent formats and explicit resource limits.
- Provide context-aware compilation and scanning entry points.
- Keep byte offsets stable when UTF-8 input is split across stream chunks.
- Expose a command-line scanner under `cmd/acregexp`.

## Install

```bash
go get github.com/yizhibenpao/go-multiregex
```

Import the package as:

```go
import acregexp "github.com/yizhibenpao/go-multiregex"
```

`go-multiregex` currently targets Go 1.21 or newer and is intended to build
with `CGO_ENABLED=0`.

## Engine

- The current public API version is exposed as `acregexp.Version` (`0.1.0`).
  This is independent of the architecture-independent serialized format
  versions and does not promise Hyperscan wire compatibility.
- Byte literals are compiled into one Aho–Corasick automaton.
- Other expressions share a Thompson NFA.
- Block, stream, and vectored input modes are supported.
- Compiled databases are immutable and safe for concurrent scans.
- `Scratch` can be reused for allocation-sensitive block scans.
- `Database.Clone` and `Scratch.Clone` provide explicit independent-object
  lifecycle helpers while retaining the immutable database model.
- `Stream.Clone` duplicates an open stream's scan state without sharing
  mutable runtime buffers.
- `Stream.Reset` discards the current logical input and reopens the same stream
  for reuse; it is also valid after `Close`. A closed stream still rejects
  `Scan`, `Clone`, and serialization until it is reset.
- `Stream.MarshalBinary`/`Serialize` and `DeserializeStream`/
  `Stream.UnmarshalBinary` provide versioned, architecture-independent
  persistence for an open stream. A state is bound to the compiled database
  fingerprint and is not a Hyperscan stream-format compatibility promise.
- `Stream.Compress`/`ExpandStream`, `ResetAndExpand`, `ResetAndCopyFrom`,
  and `Stream.Copy` cover pure-Go compressed persistence and stream-state
  replacement/copy operations.
- Database serialization uses a versioned, architecture-independent binary
  format implemented with the Go standard library.
- `ValidateDatabase` and `IsValidDatabase` validate untrusted serialized
  databases without retaining them.
- `SerializedDatabaseInfo` and `SerializedDatabaseSize` inspect validated
  serialized databases without retaining a decoded database.
- `DeserializeOptions` and the `*WithOptions` deserialization/validation
  entry points bound serialized bytes, states, patterns, AC nodes, literal
  payloads and logical-combination depth. Zero selects fixed hard defaults;
  negative or over-hard-limit values return `ErrInvalidDeserializeOptions`.
- `Program.MarshalBinary`/`Serialize` and `DeserializeProgram`/
  `Program.UnmarshalBinary` provide a versioned, architecture-independent
  Program image with explicit capability bits and a SHA-256 payload
  integrity check. `ProgramDeserializeOptions` bounds program bytes, rules,
  strings, execution-plan groups and the embedded Database. Loading validates
  the embedded compiled Database and execution plan against the serialized
  rules/options before replacing the target; unknown versions, capabilities,
  truncation, corruption and mismatched metadata are rejected with distinct
  sentinel errors.
   Historical v1/v2/v3 images whose plan predates runtime shard/fallback
   accounting or later per-rule optimizer eligibility are rebuilt through a
   compatibility path, preserving their serialized bytes and execution contract
   rather than silently applying a newer under-budgeted runtime plan.
- `testdata/serialization/program_v1.golden` is a fixed Program v1 golden
  image used to verify deterministic bytes and cross-architecture loading;
  it is a package test fixture, not a promise of compatibility with other
  engines or future major formats.
- `testdata/serialization/program_v2.golden` fixes the non-zero
  `MaxOutputMatches` image shape and verifies v2 capability bits, output-budget
  restoration, deterministic bytes, and resource-limit behavior after load.
- Programs with non-zero `Rule.Flags` use Program format v3 and retain the
  per-rule expression flags across serialization. v1/v2 images remain
  byte-compatible for rules whose flags are zero; v3 cannot be downgraded to
  v1/v2 when doing so would discard rule flags.
- Programs with a non-zero `Limits.MaxOutputMatches` use Program format v2
  and an explicit output-budget capability; default programs remain byte-for-
  byte Program v1 images.
- `ProgramFormatVersion`, `ProgramFormatV1`, `ProgramFormatV2`,
  `ProgramFormatV3`, and `MigrateProgram` provide explicit version
  normalization. Downgrading a v2
  image with a non-zero `MaxOutputMatches` returns
  `ErrProgramMigrationUnsupported` instead of silently losing the callback
  budget; downgrading a v3 image with non-zero rule flags is rejected likewise.
- `ProgramCapabilityRules`, `ProgramCapabilityDatabase`,
  `ProgramCapabilityCompileOptions`, `ProgramCapabilityOutputBudget`, and
  `ProgramCapabilityRuleFlags`
  identify the supported Program image capabilities. `SerializedProgramInfo`
  and `SerializedProgramSize` validate an image and expose its format,
  capability bits, payload size, total size, and payload SHA-256 without
  retaining the decoded Program.
- `CompileMultiWithExtensions` mirrors the extended multi-pattern compile
  path while retaining per-expression extension parameters; `CompileSingle`
  and `CompileExtMulti` provide API-shaped single/extended entry points.
- Negative legacy compile resource limits are rejected with
  `ErrInvalidCompileOptions`; zero values alone select implementation defaults.
- `CompileContext`/`CompileMultiContext`/`CompileSingleContext` and the
  context-aware literal/extended entry points observe cancellation during
  parser shape checks, NFA/AC construction, bounded proof/plan work, and
  execution-plan/shard compilation used by `CompileSetContext`. Existing
  non-context APIs use `context.Background()`.
  Cancellation errors satisfy both
  `ErrCompileCanceled` and the underlying `context.Canceled` or
  `context.DeadlineExceeded`.
- The public `CompileSet`/`CompileSetContext` plan compiler converts an
  unexpected internal compiler panic into an error and never returns a
  partially built `Program`.
- `CompileLiteral` and `CompileLiteralMulti` compile arbitrary byte strings
  without interpreting regular-expression metacharacters, including embedded
  NUL bytes.
- `FlagLiteral` provides the same literal interpretation inside the
  Hyperscan-style `Expression` API, so literal and regular-expression rules
  can share one database. Byte mode preserves arbitrary bytes; UTF-8 mode
  validates the literal and keeps byte offsets.
- `AnalyzeExpression` exposes compile-time width, empty-match, literal,
  end-of-data, match-order, and effective-flag information without retaining
  a database. EOD/order fields are conservative metadata.
- Runtime start-position tracking is bounded by `CompileOptions.MaxActiveStarts`
  so length-constrained patterns fail with `ErrResourceLimit` instead of
  growing without a limit.
- Without any match-length upper bound in the database, later starts at the
  same NFA state are dominated by the earliest start and are not retained.
  This includes approximate matching and lower-length-only constraints;
  see the dense-stream start-dominance design covered by the package tests.
- If every expression has `MaxLength` and the graph has no `\K` start reset,
  starts already beyond the largest upper bound are not propagated further.
  All remaining starts are retained, including later valid starts.
  See the finite start-window behavior covered by the package tests.
- Mixed bounded/unbounded databases derive per-state retention from graph
  reachability: earliest-only where no bounded accept is reachable, finite
  expiration where only bounded accepts are reachable and the graph has no
  `\K`, full retention on shared paths. Budgets still apply. Construction
  requires additional graph work; it does not change the database or stream
  format. The selective start-retention behavior is covered by the package tests.
- Dense literal automata are bounded by `CompileOptions.MaxACNodes`, avoiding
  unbounded Aho–Corasick construction for oversized literal sets.
- `ExpressionExtensions` supports bounded edit-distance and Hamming-distance
  matching for byte-mode regular expressions, including groups, alternatives,
  classes, repetitions and case folding. Assertions, match-start resets and
  UTF-8 mode are excluded; distances are capped at 64. These paths use the
  bounded NFA start-position budget. See
  the approximate-matching tests for limits.
- `FlagCombination` supports Hyperscan-style logical combinations over
  expression IDs using `!`, `&`, `|`, and parentheses. Combination patterns
  use `Expression.Pattern` as the logical expression, report with `From=0`,
  and ignore other flags except `FlagSingleMatch` and `FlagQuiet`.
- `FlagPrefilter` enables a bounded conservative lowering of selected
  non-regular constructs (look-around, backreferences, recursion/conditions,
  atomic/possessive syntax and control verbs) to a regular-language
  superset. False positives are allowed by this flag; ordinary expressions
  without it still reject those constructs.
  Safe class-internal forms such as `\R`, `\C`, `\H`, `\V`, and `\N` are
  lowered to explicit rune/byte sets; malformed or unprovable classes still
  fail compilation. `\K` and `\X` remain rejected inside character classes.
- The plan-level facade exposes `Rule`, `Options`, `CompileSet`, `Program`,
  and `Scanner`, with `FindAny`, `FindAllNonOverlapping`,
  `FindAllOverlapping`, chunked `ScanBytes`, vectored `ScanVectored`, and
  `ScanReader`. The `ScanBytesContext`, `ScanVectoredContext`, and
  `ScanReaderContext` variants check cancellation before and between bounded
  32 KiB input chunks. Cancellation is sticky as `ErrScanCanceled` until
  `Reset`; errors also wrap the underlying `context` error. These synchronous
  Reader APIs cannot interrupt a `Read` already blocked in caller code.
  The legacy `Database` facade additionally provides `ScanContext`,
  `ScanVectoredContext`, `ScanWithScratchContext`, and
  `ScanVectoredWithScratchContext`; these check cancellation before and
  between the same bounded chunks. A canceled legacy block/vectored call owns
  no reusable database state; scratch state is reset at the start of each
  context-aware call and can be reused after cancellation.
  `Stream.ScanContext` follows the same bounded-check rule and leaves the
  stream open after cancellation so callers may resume or reset it.
  `Stream.CloseContext` checks cancellation before finalization; it cannot
  interrupt the final closure once that no-input operation has started.
  `Program` is immutable and can be shared; each `Scanner` owns mutable
  stream state and is single-owner, so concurrent callers must create
  independent scanners. Callbacks are synchronous and callback time is not
  included in scanner resource statistics.
  `ScanVectored` treats all chunks as one logical input and
  finalizes after the last chunk. Overlap mode
  reports every rule endpoint, including overlapping spans, in stable
  end-offset/start-offset/priority/Rule-ID order and defers callbacks until
  finalization for chunk-independent ordering. Deferred overlap endpoints
  consume `Limits.MaxBufferedBytes` and fail sticky with `ErrResourceLimit`
  when the output-sensitive buffer is exhausted. Byte, UTF-8 and mixed groups use an ordered Thompson
  machine: earliest search origin, lower Priority, lower Rule ID, then internal
  leftmost-first branch and greedy/non-greedy order. Results are emitted once
  no higher-priority thread can win. Empty matches advance one byte/rune;
  an empty match adjacent to the previous result is suppressed like Go.
  Pure literals keep the AC path. The `\K` extension resets only reported
  `Match.Start`; it does not reorder threads, restart search or move anchors.
  Rules `a\Kb` and `ab` have the same search origin on `ab`, so Priority/ID
  decide between them even though the former reports Start=1.
  Non-overlap searches cannot reuse a prefix before the current cursor.
  A reported empty result still advances one byte/rune: `a\K` on `aaa`
  reports [1,1), [3,3). Reset groups use the uncached ordered VM.
  Mixed groups keep one byte-offset priority queue: byte rules can start/end
  inside a rune, while UTF-8 rules start only at original rune boundaries.
  A UTF-8 continuation waits for its rune to finish without losing priority.
  Replaying after a byte result does not reinterpret continuation bytes as
  new runes. Empty results advance according to the winning rule's mode.
  Any UTF-8 rule requires valid UTF-8 across all supplied input, including
  data supplied after a FindAny result. Mixed groups use the uncached VM,
  even with `EnableDFA`; the homogeneous byte fast path is unchanged.
- `Program.ScanCaptures` and `Program.ScanCapturesContext` explicitly confirm
  captures for one complete input.
  It preserves the Program's winner/empty-match policy and original byte
  coordinates, with named, unmatched, nested and repeated groups. Ordinary
  scans do not construct capture programs or copy per-thread capture tags.
- `Scanner.ScanReader` processes returned bytes before a simultaneous read
  error. EOF finalizes; other Reader errors preserve consumed input for a
  later resume. Invalid byte counts return `ErrInvalidScanner` before slicing.
  After 100 consecutive `(0, nil)` reads it returns `io.ErrNoProgress` without
  finalizing; a successful read resets that count. Nil/zero, closed and
  callback-terminated scanners reject a non-nil Reader before calling `Read`.
  This synchronous API cannot interrupt a blocked `Read` and does not recover
  panics raised by Reader implementations or callbacks.
- Ordered non-overlap scanning may retain and replay an over-read suffix
  (for example `a.*z|a`). `MaxBufferedBytes` defaults to 64 MiB; exhaustion
  returns sticky `ErrResourceLimit` until `Reset`. Once the higher-priority
  continuations fail, their state/absolute-position pairs are retained as
  failure proofs and pruned from later searches. Visiting a state is not
  enough to prove failure: a newer acceptance discards pending evidence.
  `MaxReplayBytes` separately defaults to 64 MiB of conservative retained
  proof/page charges. Exhaustion is sticky `ErrResourceLimit`, not a silent
  return to unlimited rescanning. FindAny needs no replay proofs.
  Input-size work gates cover failed greedy/lazy, nullable, multi-rule,
  assertion, start-reset and UTF-8 suffixes. These tests do not replace the full release
  performance/scalability matrix.
- `AnalyzeRule` and `Program.Explain` expose conservative nullable/width,
  first-set, fixed-prefix/suffix, required literals, Guard-DAG, and AnchorPlan
  metadata. `LiteralProofs` proposes candidates in `AnalyzeRule` and records
  bounded NFA×KMP checks in `Program.Explain`: proven, unproven, or budget
  exhausted. Checks refer to the full consumed span, before any `\K` reset.
  `PrefixProof` separately certifies the position at the search origin;
  `PrefixActive`/`PrefixReason` explain automatic prefix activation or fallback.
  `WindowProofs` attempts byte-distance bounds for necessary literals,
  including alternatives to a certified prefix. A proven entry bounds the first occurrence's
  end from the search origin, including input before `\K`; `WindowActive` and
  `WindowReason` explain actual finite-window activation or fallback.
  Bounded `GuardClauses` CNF also proposes disjunctions such as `foo|bar`,
  even when no single literal is necessary. `ClauseProofs` uses NFA×rune-AC
  to certify a byte bound on the first completion of any member.
  `ClauseActive`/`ClauseReason` report actual activation or fallback.
  Certified prefix/window/clause conditions can suppress root injection;
  AC never accepts a match. Static `AnchorPlan` remains a hint.
  `Activation` identifies the selected proof and its uniform-independent-byte
  ranking estimate: more `SelectivityBits`, then smaller candidate span,
  lookahead, literal storage and member count. Exact ties retain proof order,
  preferring an equivalent prefix. Estimates are not observed hit rates.
  Optional exploration uses only the proof budget remaining after existing
  gate/first-set attempts; `PlanWork` records its enumeration charges.
  Index/window/buffer limits still apply; `*Active` fields, not the proposed
  `Activation` alone, say whether runtime filtering was actually built.
  `FirstSetProof` separately checks the compiled assertion-relaxed NFA's
  first consuming predicates and rules out zero-consumption acceptance.
  `FirstSetActive`/`FirstSetReason` explain first-character activation:
  nonnullable rules with sets covering at most half the symbol domain are
  eligible unless a positional literal was selected. Byte masks and sorted
  Unicode intervals skip only new roots, never live continuations.
  UTF-8 rules use complete runes at original rune boundaries, including in
  mixed groups. Nullable, dense, unproved and budget-limited rules retain
  full NFA activation; no extra input buffering or chunk delay is added.
  Unbounded rules may also use a separate whole-input rejection gate.
  `GateProof` certifies a necessary literal/union without a distance bound;
  `GateActive`/`GateReason` explain selection. Until `final`, all streaming
  NFA histories remain live, even if no gate literal has appeared. Only a
  condition absent from the entire supplied input can reject its rule at
  finalization. This never derives start windows from unbounded hit offsets.
  Finalization compacts surviving roots once in their original order; neither
  streaming roots nor final root iteration queries the gate bitmap per byte.
  The final list is reused through replay and cleared by `Reset`; its
  conservative allowance (24 bytes per rule) shares `MaxACBytes`.
  `DisablePrefilter` selects the full ordered-NFA comparison path, without
  disabling the exact-literal AC matcher.
- Positional and whole-input literal indexes share the `LiteralSearcher`
  protocol. They retain compact AC as the correctness/work-bound fallback;
  distinct trie terminals share one copied byte pool for skip backends.
  A single distinct literal of 8–31 bytes selects BMH; at least 32 bytes
  selects streaming Two-Way with cross-chunk periodic memory. With `EnableWM`,
  2–32 distinct literals of at least 8 bytes and at most 4:1 length spread
  select a suffix-aligned Wu-Manber backend; other sets use AC.
  `PrefilterBackend`/`PrefilterBackendReason` and
  `GateBackend`/`GateBackendReason` in `Explain` report the actual choice.
  These are deterministic backend eligibility heuristics. Positional proof
  ranking does not yet price global sharing, actual input distribution or
  total compile/scan cost, and does not promise every input is accelerated.
  The performance audit preserves historical dense-hit regressions and their
  batching repair; production-wide profitability is still not signed off.
  UTF-8 ordered rules with a fully anchored selected prefix/window also use
  the idle miss-skip path: skipped complete code points are validated, the
  cursor remains on rune boundaries, and the previous rune is preserved for
  boundary assertions. An incomplete non-final chunk waits for more input;
  malformed UTF-8 is still rejected at finalization.
- `Program.ExplainExecutionPlan` adds the deterministic P9.1 complexity image
  and exact execution-group plan. Rules are conservatively classified as
  `LiteralGroup`, `CheapDFAGroup`, `WindowNFAGroup` or `ComplexNFAGroup`;
  the returned snapshot includes stable RuleID ordering, width/branch/state
  estimates and the configured budget envelope. The compile-time plan now
  activates real independent shard execution for `FindAllOverlapping` and for
  `FindAny`/`FindAllNonOverlapping` when the rules are either literal-only or
  in the deterministic fixed-endpoint subset (non-empty, fixed byte width,
  with no `\K`, approximate or combination semantics; assertions/captures,
  fixed-width alternation and fixed-count repetition are allowed), or in the
  finite greedy-linear subset (finite variable width, no alternation,
  assertion, capture, lazy, `\K`, approximate or combination semantics); raw
  endpoints are merged at the Program layer with stable ordering, priority
  and deduplication. A mixed rule set may compile complex ordered rules,
  including ordinary unbounded-width rules, into a separate per-search-origin
  ordered fallback while simple rules use independent shards; the fallback
  preserves lazy quantifiers, overlapping alternations, captures and supported
  assertions, and reuses bounded prefix/gate/first-set/candidate indexes before
  handing candidates to the shared selector. Rules with `\K` are excluded from
  endpoint shards: `FindAny` may use an origin-aware ordered fallback, while
  `FindAllNonOverlapping` conservatively keeps the complete ordered machine.
  Approximate/combination semantics and mixed byte/UTF-8 state clocks keep the
  complete exact matcher. Pure literal AC shards, deterministic
  fixed-endpoint/finite-greedy regex shards and byte-mode NFA shards with complete
  non-nullable start filters now share a global first-byte candidate index:
  only possible shards are scheduled, while idle shards advance through a
  state-preserving skip path that validates UTF-8 and preserves partial code
  points. Shards without complete start filters remain conservatively
  scheduled. Full-mode runtime scheduling is not yet complete.
  `Scanner.Stats` exposes `ExecutionShardDispatches` and
  `ExecutionShardSkips` for this audit.
  `Limits.MaxShardNFAStates`/
  `MaxShardACBytes` enable deterministic first-fit shard packing, while
  `MaxTotalNFAStates`/`MaxTotalACBytes` reject conservative plan totals.
  `Limits.MaxTotalBytes` adds a Program-wide conservative compile estimate
  gate; the estimate includes indexes actually built for both the main ordered
  program and any per-search-origin ordered fallback. `ExplainExecutionPlan`
  exposes its NFA, index, metadata, shard and total-byte components. Zero leaves
  these additional gates disabled.
  `Limits.MaxRuntimeBytes` adds a per-Scanner retained-storage gate across
  pending output, input, NFA workspace, DFA, replay, execution shards and
  capture confirmation; `Scanner.RuntimeStats` exposes current/peak usage and the
  resource that exhausted the budget. Zero records usage without adding this
  runtime gate.
  `Limits.MaxOutputMatches` independently bounds callbacks per Scanner or
  CaptureScanner; zero disables it. The limit counts callbacks actually
  invoked, and exhaustion returns sticky `ErrResourceLimit` before the next
  callback. `Scanner.Stats`/`CaptureScanner.Stats` expose the emitted count.
  Parser shape limits (`MaxPatternBytes`, `MaxASTDepth`, `MaxASTNodes`,
  `MaxAlternationBranches`, `MaxRepeatCount` and `MaxCharClassRanges`) reject
  oversized or structurally explosive expressions before NFA construction.
  Zero selects bounded implementation defaults; negative values are invalid.
  BMH/WM verification exceeding `8*chunkBytes+64` probes switches to AC,
  rebuilding from bounded history and suppressing already delivered hits.
  Prefix replay preserves this fallback until scanner `Reset`.
  Two-Way preserves linear verification rather than using that per-call
  work guard; its fixed history still shares `MaxACBytes`, and budget
  exhaustion retains AC. Old backend enum values remain unchanged.
  Skip positional indexes may reserve 64 extra candidate slots to batch
  scans of already available input. Extra storage shares `MaxACBytes`;
  insufficient space retains the same backend with unbatched scanning.
  Required proof lookahead and the input/replay-buffer limit do not grow.
  All backends report overlapping hits, including cross-chunk and
  variable-length suffix hits; only the NFA accepts regex matches.
  The new backend's proof boundaries are covered by the package tests,
  streaming invariants, tests and measurement contract.
- `MaxGuardNodes`/`MaxLiteralBytes` validate retained analysis metadata;
  `MaxNFAStates` bounds NFA compilation and `MaxACBytes` validates estimated
  dense AC storage. `MaxProofStates` is a per-rule product exploration/work
  budget (default 65,536), shared across candidates, CNF construction,
  clause/gate proofs, the subsequent first-set proof and optional alternative
  planning. Exhaustion drops the
  optimization, not the rule; negative values are rejected. These are not a
  total compilation-heap limit. `MaxGuardClauses`/`MaxLiteralsPerClause`
  default to 32/16 and reject negative values. CNF limits drop whole
  conjuncts, never individual disjuncts; `GuardCNFLimited` records weakening.
  `GuardCNFWork`, `PlanWork` and proof `Work` expose shared-budget charges.
  `MaxActivationWindow` bounds prefix/window/clause lookahead
  (default 4,096 bytes). Window proofs share the per-rule proof budget; consuming
  cycles, overlong conservative bounds and budget exhaustion leave full NFA matching.
  UTF-8 other-symbol transitions conservatively charge four bytes.
  The compact prefix/window/clause index checks array-capacity growth before allocation.
  Negative AC and activation-window limits are rejected.
  Its `MaxACBytes` footprint includes existing literal AC storage plus the
  prefix/window/clause index and one scanner's candidate bitmap ring and window frontiers
  (default index budget 64 MiB). Exhaustion disables this optimization, not matching. Existing
  exact-literal AC budget validation retains its compile-error behavior.
  First-set masks/table use only the remaining shared AC budget after the
  positional and gate indexes. They share private immutable analysis ranges;
  `FirstSetBytes` reports their separate conservative retained-storage charge,
  not total compiler/process memory.
  Optional skip tables, the unique byte pool and one scanner's circular
  history (longest selected literal minus one byte) share that AC allowance.
  Optional batching adds `64*(ceil(ruleCount/64)+1)*8` candidate-ring bytes
  after skip-table allocation; `PrefilterBytes` includes this allowance.
  Insufficient space for skip tables retains compact AC; failure to fit the base index
  still disables prefiltering rather than dropping rules.
  A selected clause indexes every member, with its own length and before-gap;
  partial index construction disables the whole optimization. Variable-length
  hits cannot move the already-marked interval frontier backward.
  Incomplete prefix/window/clause lookahead at a chunk edge uses ordinary live NFA
  seeding, without delaying ready matches or enlarging the ordered replay
  buffer. Skip searchers separately retain their fixed, budget-charged tail.
  Overlapping hit windows mark only their newly extended tail. A committed
  cursor still inside retained lookahead reuses that AC pass; deeper replay
  or a cursor beyond scanned input starts an independent frontier generation.
  With every rule anchored and no live threads, the byte path batches
  root-alphabet misses but retains the largest certified before-gap.
  UTF-8/mixed groups keep their normal decoder clock instead of this shortcut.
- Whole-input gates share the compact AC implementation and the remaining
  `MaxACBytes` budget after literal and activation indexes. Their retained
  workspace is one seen bitmap, not input history or per-hit objects.
  Seen conditions survive commits/replay; scanning stops after all have
  appeared. A separate empty `final` call cannot save matcher work already
  performed on earlier chunks. This is not an online absence oracle.
  Final rejection prunes impossible live rules and invalidates old DFA
  transitions before recaching with the fixed rejected-root set. Retained
  subset charges/cumulative counters are kept; frozen caches stay frozen.
  UTF-8 input validation still runs when all rules are rejected.
- `EnableDFA` enables a scanner-local bounded lazy transition cache for
  ordered byte groups without assertions, including nullable expressions.
  Cache keys preserve thread order and pending acceptance; transitions use
  first-source tags, not minimum-start all-endpoint relations. A hit executes
  the cached step instead of a shadow NFA step. Register transfer fills the
  preallocated NFA-sized work buffer by index, publishing it once per step
  rather than appending each thread to the machine's slice.
  Budget exhaustion freezes the
  cache while the same live ordered machine continues uncached, without
  cache-fallback replay. UTF-8/assertion groups retain the ordered NFA.
  Position-specific proof pruning bypasses the position-independent cache;
  re-entry synchronizes the actual live subset. Pruned transitions are never
  stored as ordinary byte transitions.
  Defaults are 65,536 states and 1 TiB (1,024 GiB) conservative
  cache-storage charges, separate from the replay-buffer limit. The byte
  budget is a lazy accounting/freeze threshold, not preallocated memory or a
  process-wide RSS limit; each scanner cache grows on demand, and concurrent
  scanners can therefore retain substantial memory before reaching their
  individual limits.
  `DFAPromoteAfter` defaults to 3 exact ordered-subset observations; 1
  restores immediate promotion, not unlimited caching. Only the empty initial
  state is bootstrapped. Cold candidates retain a key/count, not a dense
  transition table. Candidates and promoted states share `MaxDFAStates`;
  their maps/keys share `MaxDFABytes`. Cold charges are not refunded on
  promotion because allocated map buckets survive deletion.
  Every 1,024 eligible lookups form a sample, across chunks and match
  boundaries. Fewer than 16 transition hits freezes the cache until Reset;
  this heuristic can sacrifice future speed when the input distribution
  changes, never matching results. Final Gate invalidation restarts sampling
  without clearing cumulative counters or resurrecting a frozen cache.
- `Scanner.Stats` exposes cache hits, misses, states, storage charges, and
  freeze status, ordered-engine activation, and current/peak buffered bytes.
  `TerminationReason` distinguishes `none`, `callback`, `canceled`, and
  `resource_limit`; `Reset` clears the reason together with scanner state.
  `DFAColdStates`, `DFADeferred` and `DFAFreezeReason` expose exact cold
  candidate counts, observations deferred below the promotion threshold,
  and ordered-cache freeze causes. Warm-up may now require repeated chunks
  before rare subsets become cached; steady-state hits remain allocation-free.
  `ScanSteps` counts matcher consumption, including replay; `ReplayHits`,
  `ReplayBytes`, and `ReplayPages` expose proof pruning and retained storage,
  including pooled pages. Charges are not a process-heap/RSS limit.
  Warm cache hits do not allocate per byte. `Reset` discards the cache.
  Positional root filtering normally bypasses the cache. One certified
  exception reuses the ordinary table: every rule must have a nonnullable
  first-set proof, the live thread subset must be empty with no pending
  match, and the current byte must be outside their first-byte union.
  Omitted roots then cannot accept or survive this step. The union
  charges 32 bytes to the AC budget; there is no second transition table.
  Missing proofs, live threads or root-capable bytes keep the uncached path.
  Only empty self-loops are newly cached: at most 256 transitions of 96
  charged bytes each, sharing the existing limits and reuse policy. Re-entry
  uses a reusable, budget-charged lookup-key buffer instead of per-match keys.
  This exception has correctness/resource tests, not performance release
  sign-off: the latest matrix also has slower DFA control medians, and a
  code-generation/hot-path regression has not been ruled out.
  `PrefilterScanned`/`PrefilterHits`/`PrefilterSkipped`/`PrefilterFallbacks`
  expose literal-index work and chunk-edge fallback; `PrefilterCandidates`
  counts candidate bitmap writes, including replay. `NFAStateVisits` counts unique
  uncached ordered closure visits, not work hidden inside cached transitions.
  `PrefilterBackend`/`GateBackend`, `PrefilterSearchChecks`/`GateSearchChecks`
  and `PrefilterSearchFallback`/`GateSearchFallback` expose selected searchers,
  probe work and their AC fallback. Checks are not NFA work or total CPU cost.
  `GateActive`/`GateBytes`, `GateFinal`/`GateRejected`, and
  `GateScanned`/`GateHits`/`GateSkipped` separately report whole-input gate
  storage, final rejection, rule-output visits and bypassed rejected roots.
  `GateSkipped` preserves uncached-VM root order, early acceptance and
  mixed byte/rune eligibility even though rejected roots are counted in gaps.
  `FirstSetActive`/`FirstSetBytes` and `FirstSetSkipped` report first-character
  filtering and uncached new-root exclusions. Pure-byte first-set transitions
  remain DFA-cacheable because the predicate depends only on the keyed byte,
  not its position. Cache hits do not increment skipped-root counters.

## Quick start

Install the module:

```bash
go get github.com/yizhibenpao/go-multiregex
```

The package name remains `acregexp`, so the module can be imported with an
alias that makes the relationship explicit:

```go
package main

import (
    "fmt"

    acregexp "github.com/yizhibenpao/go-multiregex"
)

func main() {
    db, err := acregexp.Compile([]acregexp.Expression{
        {ID: 100, Pattern: "GET"},
        {ID: 200, Pattern: `https?://[^\s]+`},
    }, acregexp.CompileOptions{Mode: acregexp.ModeBlock})
    if err != nil {
        panic(err)
    }

    input := []byte("GET https://example.com")
    err = db.Scan(input, func(m acregexp.Match) error {
        fmt.Printf("id=%d range=[%d,%d)\n", m.ID, m.From, m.To)
        return nil
    })
    if err != nil {
        panic(err)
    }
}
```

The database is immutable and can be shared by concurrent scans. Reuse a
`Scratch` or a `Stream` when a hot path needs to control allocations.

## Syntax boundary

The parser is based on Go's `regexp/syntax` Perl-compatible subset, which is
also close to the regular-expression subset accepted by Hyperscan. It supports
alternation, grouping, captures, character classes, Unicode properties,
quantifiers, inline flags, anchors, word boundaries, and non-greedy quantifier
syntax.

Named captures accept `(?P<name>...)`, `(?<name>...)`, and `(?'name'...)`.

The `Database` API reports all matching end positions; quantifier laziness does
not filter those results. Ordered result selection belongs to `CompileSet`.
The portable `$` and `\v` semantics intentionally differ from Go's `$` and
vertical-tab escape; see the definitions below.

Portable escape normalization also covers `\e`, braced octal `\o{...}`,
ASCII control `\cX`, fixed-width hexadecimal `\uNNNN`/`\UNNNNNNNN`,
`\N` (non-newline), `\N{U+...}` code-point escapes, `\Z` and non-multiline
`$` (end of text or immediately before a final newline), and `\K` match-start
reset.
Pattern-start control verbs `(*UTF)`, `(*UTF8)` and `(*UCP)` enable the
corresponding per-expression modes without requiring API flags. `(*UTF)` is a
portable alias for UTF-8 mode; UTF-16/UTF-32 control modes are not supported
because the engine's logical input is bytes with optional UTF-8 decoding.
An expression whose effective match is empty still requires `FlagAllowEmpty`.
Extended-mode `(?x)` and scoped `(?x:...)` whitespace/comment handling are
normalized before compilation; branch-reset groups, `(?n)`, `(?J)`, and
noncapturing comment groups do not affect ordinary whole-match reporting.
The explicit capture API below additionally preserves their numbering rules.

With `FlagUTF8 | FlagUCP`, the Perl shorthands `\d`, `\s`, `\w` and their
negations use Unicode properties, and word-boundary assertions use Unicode word
characters. Without `FlagUCP`, shorthand and boundary behavior remains the
ASCII-compatible mode.

Without `FlagPrefilter`, the engine deliberately rejects constructs that
require backtracking or non-regular state, including backreferences,
look-around assertions, recursive patterns, atomic groups, and possessive
quantifiers. `\X` is supported in UTF-8 mode with exact Unicode 14.0.0
extended-grapheme-cluster boundary semantics and remains rejected inside
character classes. With `FlagPrefilter`, the rejected constructs are lowered only
through the bounded superset rules documented in the compatibility matrix;
false positives are then part of the contract. `\R` is implemented
with CRLF-aware line-break matching outside classes; inside a character class
it denotes the individual line-break code points.
`\C` is implemented as a byte wildcard for non-UTF-8 expressions and is
rejected with `FlagUTF8`; inside a non-UTF-8 character class it denotes the
full byte range. `\N` denotes the non-newline set inside a character class.
`\h`, `\H`, `\v`, and `\V` are implemented as portable character predicates
outside character classes and are expanded inside character classes,
including mixed positive and negated classes.
Constructs outside that lowering set still fail during compilation rather than
silently changing their meaning.
Unsupported constructs are returned as `*CompileError` and also satisfy
`errors.Is(err, acregexp.ErrUnsupportedSyntax)`; the `CompileError.Index` and
`ID` identify the offending expression. Malformed syntax remains a normal
parse failure and is not classified as unsupported. This distinction is stable
across block, stream, and vectored compilation.

Matches use byte offsets. UTF-8 expressions validate input and preserve
correct offsets even when a stream or vectored input splits a UTF-8 sequence
between chunks. A database may mix UTF-8 expressions with byte-mode
expressions; the two NFA tracks share the logical byte offsets.
Byte-mode literal escapes such as `\xFF` denote individual input bytes;
Unicode code-point matching requires `FlagUTF8`. Fixed-width Unicode escapes
are normalized to code-point literals; in ByteMode, code points outside the
byte domain do not match arbitrary UTF-8 encodings.

Logical combinations use the cumulative match status of their referenced
expressions during a block, stream, or vectored scan. A combination is
evaluated when one of its operands matches; a combination that is already
true without any operand match is evaluated once at end of input.

## Command-line scanner

From this module directory:

```text
go run ./cmd/acregexp -rules ./examples/cli/rules.json ./examples/cli/input.txt
go run ./cmd/acregexp -rules ./examples/cli/rules.json -explain
go run ./cmd/acregexp -rules ./examples/cli/rules.json -check ./examples/cli/checks.json
go run ./cmd/acregexp -rules ./examples/cli/rules.json -bench 3 ./examples/cli/input.txt
go run ./cmd/acregexp -rules ./examples/cli/rules.json -bench 3 -bench-stream ./examples/cli/input.txt
```

The first command prints JSON Lines with exclusive byte ends:

```json
{"rule_id":1,"start":0,"end":5}
{"rule_id":2,"start":6,"end":9}
{"rule_id":1,"start":10,"end":14}
```

Omit the input path, or use `-`, to scan standard input. Flags precede the
optional single input path. Rule files are UTF-8 JSON objects, at most 16 MiB,
with `rules` and optional `options`. Each rule requires a non-null `Expr`
string; `""` deliberately enables an empty regex. Other fields use `Rule`
defaults. `options` uses the exported `Options`/`Limits` field names and
numeric enums. CLI defaults are byte mode and **all non-overlapping** results;
`"MatchMode":0` selects FindAny and `"InputMode":1` selects UTF-8.
Unknown fields, null rules and trailing JSON values are rejected.

`-explain` compiles without reading scan input and writes one JSON analysis
array. It uses the Go `RuleAnalysis` representation; byte literals are base64.
Successful scans, including zero matches, exit 0; usage/config errors exit 2;
input, matching and output errors exit 1 with diagnostics on stderr.
Output may contain valid prefix results before a late error: always check
the exit status. Streaming input is not read wholesale; config decoding,
compilation and JSON output have their own allocation costs.

`-check SUITE` runs a rule-set regression corpus without reading stdin. Each
case provides text or base64 input, the complete ordered `(rule_id,start,end)`
vector, and an optional exact expected runtime error. It checks four
configurations (configured, unfiltered NFA, filtered NFA, filtered DFA) and
five input forms (block, chunks of 1/7 bytes, deterministic irregular chunks,
Reader). The example produces 80 passing JSON Lines. A mismatch exits 1;
malformed suites exit 2. Explicit per-configuration/input overrides can
describe valid prefix differences on late errors. `-check` and `-explain`
are mutually exclusive and accept no input path. See the CLI guide for the
schema and limitations; these are correctness checks, not timing benchmarks.

The CLI tests document configuration, resource, and I/O boundaries.

`-bench N` emits a JSON report of N fresh compiles and N cold
`NewScanner + ScanBytes(final)` calls. `-bench-stream` instead measures N
non-final chunks on one scanner after four warmup chunks and an excluded
post-GC priming/reset cycle, then finalizes outside the timer; it requires
non-empty input and all-non-overlapping mode.
This is a continuous concatenated input, not independent-file latency.
Neither mode calls Reset to pretend that rebuilt caches are warm.
Reports retain all timing samples, nearest-rank p50/p95/p99, process-wide
allocation deltas, scanner work counters and workload/build identities.
Inputs are loaded outside the timer, up to 64 MiB; N must be 1..1,000,000.
These flags are exclusive with Explain/check. Tiny examples only verify
operation, not production speed. See the benchmark scripts and package tests for exact boundaries, fingerprint limitations,
and reproducible comparisons.

## Verification

From this directory:

```text
go test ./...
CGO_ENABLED=0 go test ./...
go vet ./...
go test -run '^$' -bench . -benchtime=200ms
go test -run '^$' -fuzz=FuzzCompileAndScan -fuzztime=2s
```

The race detector is a Go toolchain feature that requires cgo on Windows;
the library itself does not import cgo or a C library.

The rule-scale matrix exercises 1, 10, 100, 1,000 and 10,000 distinct finite-
window expressions against known IDs/spans, in full/automatically filtered
NFA and DFA modes. It checks whole/chunked input and, for smaller sets,
one-byte Reader input. This also runs as part of the full tests and takes
longer than the small regression tests.
The gated mixed-scale reuse test additionally combines literal, short-NFA,
alternation, bounded-prefix and lazy-dotstar rules at 1,000 and 10,000 rules,
with an optional 20,000-rule release run, and checks optimized-vs-baseline
results plus concurrent Scanner reuse. The optional mixed soak repeats the
same 10,000-rule workload for 1,000 Reset/reuse rounds (or 20,000 rules for
500 rounds in the release scale) and checks every callback result after each
reset; `ACREGEXP_MIXED_SOAK_ROUNDS` overrides the round count for a controlled
longer or shorter run.

```text
go test -run '^TestRuleScaleDensityMatrix$' -count=1
ACREGEXP_MIXED_SCALE=1 go test -run '^TestMixedRuleScaleConcurrentReuse$' -count=1
ACREGEXP_MIXED_SCALE=1 ACREGEXP_RELEASE_SCALE=1 go test -run 'TestMixedRuleScaleConcurrentReuse/rules=20000$' -count=1
ACREGEXP_MIXED_SOAK=1 go test -run '^TestMixedRuleScaleLongSoak$' -count=1 -timeout=20m
ACREGEXP_MIXED_SOAK=1 ACREGEXP_RELEASE_SCALE=1 go test -run '^TestMixedRuleScaleLongSoak$' -count=1 -timeout=20m
go test -run '^$' -bench '^BenchmarkRuleScaleDensityMatrix$' -benchtime=300ms -cpu=1
go test -run '^FuzzDatabaseCaptureMalformedLifecycle$' -fuzz '^FuzzDatabaseCaptureMalformedLifecycle$' -fuzztime=15s -parallel=1
```

The benchmark has 80 cases: four execution configurations, five rule counts,
and four deterministic 4 KiB inputs (no literal hits, 1/64 positive cells,
all positive cells, or literal hits with an invalid regex prefix). It enables
WM selection but does not force a backend. Compilation, scanner creation,
four-block warmup and one post-GC priming scan are excluded from timing;
callback counts and consumed bytes are checked. Large unfiltered baselines can take many minutes even
with a short benchtime; excluded warmup still consumes wall-clock time.
Extra counters report NFA work, candidates and cache
behavior. It is a warm finite-window slice, not the complete release matrix,
an end-to-end memory bound, or a general automatic-filter profitability claim.
Dense and literal-hit-only inputs expose cases where filtering plus DFA is
slower than DFA alone; see the benchmark scripts for reproducible samples and
the remaining release gates.

The `cmd/acregexp -bench` JSON report includes observed Go heap allocation
start/end/peak, peak heap-in-use, peak runtime `Sys`, and GC-count fields for
each compile/scan measurement. The Windows
`scripts/benchmark-real-corpus.ps1` gate additionally runs each CLI benchmark
as a child process and records sampled process Working Set (RSS-equivalent)
and private-memory peaks in the persisted JSON report. These are audit
observations, not hard memory limits; other deployment platforms still need
their native RSS evidence.

On Linux, `cmd/acregexp/rssrunner` and
`scripts/measure-rss-linux.sh` provide the corresponding pure-Go process
probe. The runner uses `/proc/<pid>` plus the child `wait4` resource usage;
it does not use cgo, Python, or a C library:

```text
scripts/measure-rss-linux.sh --sample-ms 10 -- \
  ./acregexp -rules /tmp/rules.json -bench 1 /tmp/input.bin
```

The JSON report marks `rss_supported` and `private_supported` separately:
some kernels expose RSS but restrict `smaps_rollup`, so private-memory
evidence must not be inferred from a zero value.

The Linux real-corpus equivalent uses the same fixed source/rule/binary
fixture shape as the Windows gate and stores CLI reports plus RSS sidecars:

```text
ITERATIONS=1000 BINARY_ITERATIONS=20 \
  ./scripts/benchmark-real-corpus-linux.sh
```

For execution-sharded non-overlapping scans, a final `ScanBytes` call whose
input is larger than 32 KiB is consumed in internal 32 KiB windows. This keeps
high-density binary output backpressure bounded without changing logical
offsets, callback ordering, or the caller's resource limits. Overlapping
matching still retains its documented pending-output limit. The warmed
execution path reuses its callback, pending partition, and ordering workspace,
so the real-corpus warm-stream gate remains at 0 B/op and 0 allocs/op after
warmup.

### Sparse candidate-root traversal

For homogeneous byte or UTF-8 plans with positional filtering, candidate
bits can be stored in Priority/ID root order. A filtered boundary visits the
set bits plus unfiltered rules rather than testing every rule. Mixed groups,
incomplete chunk lookahead and compacted final-Gate roots keep the original
traversal. Ordering, early acceptance and skipped-root counters are unchanged.

The optional compile-time metadata charges
`64 + 8*rules + 8*ceil(rules/64)` additional bytes to `MaxACBytes`, after all
existing indexes. If that remaining budget is unavailable, the original bit
layout is retained without displacing an existing index. There is no new
public option or cache mode. `math/bits` is portable Go; no ISA-specific
source or C dependency is added. Candidate density, not rule count alone,
determines the benefit; this is not a general throughput guarantee.

```text
go test -run '^TestPrefixRootOrder' -count=1
go test -run '^$' -bench '^BenchmarkPrefixRootCandidateDensity$' -benchtime=400ms -cpu=1
go test -run '^$' -fuzz '^FuzzPrefixRootOrderDifferential$' -fuzztime=60s -parallel=1
```

The mechanism benchmark compares indexed and original bitmap order inside
the same binary, using unique/shared literals and partly unfiltered rules.
Both variants allocate metadata during compilation; the off variant clears
its pointers before scanning but keeps the conservative charge. This is not
an equal-retained-heap experiment or proof of heap savings. Both check match count, ID,
span length and actual consumed input after warmup.

### Certified root-only DFA self-loops

A nonempty cached self-loop can defer rewriting its thread start tags when
the ordered state is unchanged, no match is pending or accepted, and every
target source is a newly injected root at the current input origin. State
order stays intact; one 64-bit start tag represents the whole set. Ordinary
cached transfers, NFA boundaries and new feeds materialize individual tags
before using them, including freeze, final-Gate and end-of-input paths.

This adds no cache state, public option or statistics field. The metadata
fits the existing fixed header/transition allowances; state, byte and reuse
limits are unchanged. Other transitions still transfer their actual thread
vectors. Small chunks may materialize at every feed, and dense shared
continuations are not automatically cheaper. This is not general lazy NFA
execution or a universal throughput guarantee.

```text
go test -run '^TestOrderedRootLoop' -count=1
go test -run '^$' -bench '^BenchmarkOrderedRootLoopMaterialization$' -benchtime=400ms -cpu=1
go test -run '^$' -fuzz '^FuzzOrderedRootLoopDifferential$' -fuzztime=60s -parallel=1
```

The mechanism benchmark clears only the self-loop certificate in its off
variant after warmup. Both variants retain the same metadata and cache,
and check absolute match offsets, IDs, consumed bytes and stable cache work.

## Explicit complete-input captures (2026-10-25)

```go
p, err := acregexp.CompileSet([]acregexp.Rule{
    {ID: 1, Expr: `(?P<prefix>a)\K(?P<suffix>b)`},
}, acregexp.Options{MatchMode: acregexp.FindAllNonOverlapping})
if err != nil {
    panic(err)
}
err = p.ScanCaptures([]byte("ab ab"), func(m acregexp.CaptureMatch) bool {
    fmt.Println(m.RuleID, m.Start, m.End, m.Captures)
    return true
})
if err != nil {
    panic(err)
}
```

`CaptureMatch` embeds the ordinary `Match` and owns `[]Capture`, whose fields
are `Name string` and `Start, End int64`. Group zero is the reported whole
match; all offsets are half-open byte ranges in the original input. An
unmatched group is `[-1,-1)`, distinct from a participating empty group.
Results may be retained or modified after callbacks. Repeated captures keep
the last participating iteration, not a history of iterations. With `\K`, a
capture may precede the reported whole-match start: the first example result
has whole `[1,2)`, prefix `[0,1)`, and suffix `[1,2)`.

Confirmation uses the actual resumed search cursor, including suppressed
adjacent empty matches, and the original anchor/word/rune context. It stops
at the already-proved endpoint rather than exploring failed greedy suffixes
again. It is not a regexp search on a sliced match. Internal `\K` protection
groups never consume public group numbers. Branch-reset alternatives reuse
numbers and following groups start after the largest alternative; a shared
name applies to the shared number. Conflicting names for that one number
return an error before that result's callback. Existing accepted `(?n)`,
`(?-n)`, `(?n:...)` forms suppress only unnamed captures in their scope;
`(?J)`/`(?-J)` do not remove duplicate named result slots.

`Limits.MaxCaptureBytes=0` selects 64 MiB, shared by rule indexing and all
winning-rule confirmation programs/workspaces within this call. Negative
values are invalid. Exhaustion returns `ErrResourceLimit`; `MaxNFAStates`
also applies to confirmation's extra tag states. These limits do not bound
temporary parser allocations, caller-owned results, or ordinary scanner
memory. An error can follow earlier callbacks; no partial capture is emitted
for the failing result. A nil callback runs ordinary validation/scanning
without capture construction. A false callback returns `ErrScanTerminated`.

This opt-in API creates a fresh scanner and lazily compiles each winning
rule's capture verifier per call. It intentionally allocates and costs more
than ordinary matching. Calls share no mutable capture cache in `Program`;
input must remain unchanged while a call runs. It does not provide captures
for the ordinary chunked `Scanner` or legacy all-endpoint `Database` APIs.

For callers that receive chunks or an `io.Reader`, `Program.NewCaptureScanner`
provides a separate bounded facade:

```go
cs := p.NewCaptureScanner()
emit := func(m acregexp.CaptureMatch) bool {
    fmt.Println(m.RuleID, m.Start, m.End, m.Captures)
    return true
}
if err := cs.ScanBytes([]byte("a"), false, emit); err != nil {
    panic(err)
}
if err := cs.ScanBytes([]byte("b"), true, emit); err != nil {
    panic(err)
}
```

`CaptureScanner` retains input and emits captures only after `final=true`,
because a later suffix can change the winning rule or capture path. It provides
`ScanVectored`, `ScanReader`, `Reset`, and `BufferedBytes`; the
`Stats` snapshot reports current/peak retained input and the same
`TerminationReason` values (`none`, `callback`, `canceled`, `resource_limit`);
`Reset` clears the snapshot.
`ScanBytesContext`, `ScanVectoredContext`, and `ScanReaderContext` variants
check cancellation before and between bounded 32 KiB chunks. Cancellation is
sticky as `ErrScanCanceled` until `Reset`, and context errors wrap the
underlying cancellation. Vectored chunks are one logical input and captures are
emitted after the final chunk. The retained input is
bounded independently by `Limits.MaxCaptureInputBytes` (default 64 MiB);
exhaustion returns sticky `ErrResourceLimit` until `Reset`. Reader bytes
returned together with a non-EOF error are retained, so a later
`ScanReader` call can resume. This is a bounded capture slow path, not a
large-file constant-memory scanner.

The legacy all-endpoint `Database` API has a separate opt-in slow path:

```go
db, err := acregexp.Compile([]acregexp.Expression{
    {ID: 1, Pattern: `(?P<word>a+)`},
}, acregexp.CompileOptions{Mode: acregexp.ModeBlock})
if err != nil {
    panic(err)
}
err = db.ScanCaptures([]byte("aa"), func(m acregexp.CaptureMatch) bool {
    fmt.Println(m.ID, m.From, m.To, m.Captures)
    return true
})
```

`Database.ScanCaptures` preserves legacy all-endpoint reporting: every
ordinary `Database` result is confirmed independently, so a greedy expression
may produce multiple end positions for the same start. It supports block,
stream and vectored databases and returns byte offsets in the original input.
The callback receives both the legacy `ID`/`From`/`To` fields and the equivalent
`RuleID`/`Start`/`End` aliases. `DatabaseCaptureOptions.MaxCaptureBytes`
defaults to 64 MiB and bounds retained confirmation work for one call.
If a combination, approximate or `\K` expression actually produces a callback
result, that result returns `ErrCaptureUnavailable`: the legacy callback result
does not retain the logical operands, original search origin, or enough
metadata for exact confirmation. An unsupported rule that does not match does
not block captures for other rules in the same database. A database restored
through the legacy serialized format returns `ErrCaptureUnavailable` before a
non-nil capture callback can be used, because source expressions are not part
of that wire format. A nil callback still performs the ordinary scan without
capture construction.

For chunked or `io.Reader` input with the same all-endpoint semantics,
`Database.NewCaptureScanner` provides the bounded facade used by the
`Program` capture path. It retains input until finalization, then calls
`Database.ScanCaptures`; `Database.ScanCapturesContext`,
`Database.ScanCapturesWithOptionsContext`, and the context-aware capture
scanner methods provide the same bounded cancellation contract.
`Database.NewCaptureScannerWithOptions` additionally
sets `MaxCaptureBytes` and `MaxCaptureInputBytes`. The default retained-input
limit is 64 MiB, exhaustion is sticky `ErrResourceLimit` until `Reset`, and
ordinary `Database.Scan`/`Stream.Scan` remain unchanged.

Ordinary scans do not copy capture tags or check the capture cursor on
reported commits. Capture callbacks advance their own byte/rune cursor;
only a suppressed adjacent empty result uses the internal hook. That path
still has a real branch, so universally zero overhead and P7 performance
acceptance are not claimed. See the benchmark scripts for reproducible measurements.
