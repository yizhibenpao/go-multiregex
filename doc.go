// Package acregexp provides a pure-Go, architecture-independent multi-
// expression regular-expression engine.
//
// Literal expressions use a shared Aho–Corasick prefilter and general
// expressions use bounded Thompson-NFA execution with optional conservative
// prefilters and lazy DFA caching. Database, stream, vectored, scratch,
// serialization, and plan-level ordered scanning APIs are independent of Cgo
// and processor-specific instructions.
//
// The legacy Database API reports all ordinary matching endpoints. The
// plan-level Program API provides ordered any/non-overlapping matching and
// explicit capture slow paths. Resource limits are enforced as bounded
// degradation or explicit errors; unsupported non-regular constructs are
// rejected during compilation rather than silently changing meaning.
package acregexp
