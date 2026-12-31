# Optional boolean block AOT plans

`CompileBlockAOT(ctx, db, options)` compiles an immutable boolean matcher from
an existing block database. It discovers sufficient witnesses, proves which
rules they cover, and retains rules whose coverage cannot be proved. A missing
proof never permits rejecting an input.

The compiler determinizes and minimizes the complete boolean language,
including substring search and beginning/end assertions. An unsupported
database or exhausted compilation budget returns no plan and a report with a
fallback reason. Cancellation and invalid options return errors. The source
database remains unchanged.

The default independent compilation limits include 65,536 DFA states, 256 MiB
of conservative allocation accounting, and a 16 MiB final plan. Allocation
accounting is not a process RSS or Go TotalAlloc limit. These limits do not
change the lazy DFA runtime limits.

Serialize a successful plan with `plan.MarshalBinary(db)`. Load it with
`db.WithBlockAOT(sidecar)`, which returns a clone with the validated plan
attached. The sidecar is bound to the exact source database serialization.
It is optional and is not embedded into the general database format.

`Database.Any` and `Database.AnyString` use an attached generic Go plan.
`BlockAOTBackend()` returns `"generic"` when that plan is active. Ordinary
callback scans retain their existing execution and reporting semantics.
The generic plan needs no assembly, CPU feature detection, or native library.

An absent or invalid optional sidecar may fall back to the original database.
Only `ErrInvalidBlockAOTPlan` permits this fallback; errors in the source
database must still be returned. The checksums detect accidental corruption
and source mismatches; they do not authenticate an untrusted publisher.

The `regexdbtool` package and `cmd/regexdb` provide file-based compilation.
Tests cover compiler budgets, cancellation, assertions, proof conservatism,
serialization damage, source binding, scratch reuse, and unchanged callbacks.
Tests requiring a private frozen database are opt-in through `ASKY_P1_PEREX`
and skip when that input is not supplied.
