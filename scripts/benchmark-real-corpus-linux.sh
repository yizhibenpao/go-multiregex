#!/usr/bin/env bash
set -euo pipefail

iterations="${ITERATIONS:-1000}"
binary_iterations="${BINARY_ITERATIONS:-20}"
sample_ms="${RSS_SAMPLE_MS:-10}"
go_executable="${GO_EXECUTABLE:-go}"
go_build_flags=(-buildvcs=false)
output_dir="${OUTPUT_DIR:-}"

usage() {
  echo "usage: ITERATIONS=N BINARY_ITERATIONS=N RSS_SAMPLE_MS=N OUTPUT_DIR=DIR $0" >&2
}

is_positive_integer() {
  [[ "$1" =~ ^[0-9]+$ ]] && (( 1 <= 10#$1 && 10#$1 <= 1000000 ))
}

if ! is_positive_integer "$iterations" ||
  ! is_positive_integer "$binary_iterations" ||
  ! [[ "$sample_ms" =~ ^[0-9]+$ ]] ||
  (( sample_ms < 1 || sample_ms > 1000 )); then
  usage
  exit 2
fi

script_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
module_root="$(cd -- "${script_root}/.." && pwd -P)"
repo_root="$module_root"

if [[ -z "$output_dir" ]]; then
  output_dir="$(mktemp -d "${TMPDIR:-/tmp}/acregexp-real-corpus-linux-XXXXXX")"
else
  output_dir="$(mkdir -p -- "$output_dir" && cd -- "$output_dir" && pwd -P)"
  if [[ -n "$(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "OUTPUT_DIR must be empty: $output_dir" >&2
    exit 2
  fi
fi
mkdir -p -- "$output_dir"

source_input="$output_dir/source-corpus.txt"
binary_input="$output_dir/binary-corpus.bin"
rules_path="$output_dir/rules.json"
cli_path="$output_dir/acregexp"
test_binary_path="$output_dir/acregexp.test"
runner_path="$output_dir/acregexp-rssrunner"

source_files=(
  "runtime.go"
  "compile.go"
  "plan_api.go"
  "README.md"
)
: > "$source_input"
for relative in "${source_files[@]}"; do
  full_path="$repo_root/$relative"
  [[ -f "$full_path" ]] || { echo "missing source corpus file: $full_path" >&2; exit 1; }
  cat -- "$full_path" >> "$source_input"
  printf '\n--- %s ---\n' "$relative" >> "$source_input"
done

cat > "$rules_path" <<'JSON'
{
  "rules": [
    {"ID": 1, "Name": "go-declaration", "Expr": "func [A-Za-z_][A-Za-z0-9_]*", "Priority": 0},
    {"ID": 2, "Name": "resource-error", "Expr": "ErrResourceLimit", "Priority": 1},
    {"ID": 3, "Name": "vectored-api", "Expr": "ScanVectored", "Priority": 2},
    {"ID": 4, "Name": "comment", "Expr": "(?m)^//", "Priority": 3},
    {"ID": 5, "Name": "go-test", "Expr": "go test", "Priority": 4},
    {"ID": 6, "Name": "byte-mz", "Expr": "\\x4d\\x5a", "Priority": 5},
    {"ID": 7, "Name": "byte-pe", "Expr": "\\x50\\x45\\x00\\x00", "Priority": 6},
    {"ID": 8, "Name": "nul", "Expr": "\\x00", "Priority": 7}
  ],
  "options": {"MatchMode": 1, "EnableDFA": true, "EnableWM": true}
}
JSON

(
  cd -- "$module_root"
  CGO_ENABLED=0 "$go_executable" build "${go_build_flags[@]}" -o "$cli_path" ./cmd/acregexp
  CGO_ENABLED=0 "$go_executable" test "${go_build_flags[@]}" -c -o "$test_binary_path" .
  CGO_ENABLED=0 "$go_executable" build "${go_build_flags[@]}" -o "$runner_path" ./cmd/acregexp/rssrunner
)
cp -- "$test_binary_path" "$binary_input"

run_benchmark() {
  local name="$1"
  local count="$2"
  shift 2
  local report="$output_dir/$name.json"
  local stderr="$output_dir/$name.stderr"
  local rss_report="$output_dir/$name.rss.json"
  if ! "$runner_path" \
    -stdout "$report" \
    -stderr "$stderr" \
    -report "$rss_report" \
    -sample-ms "$sample_ms" \
    -- "$cli_path" -rules "$rules_path" -bench "$count" "$@"; then
    echo "$name benchmark failed; report=$report rss_report=$rss_report" >&2
    [[ ! -s "$stderr" ]] || cat -- "$stderr" >&2
    exit 1
  fi
  [[ ! -s "$stderr" ]] || {
    echo "$name benchmark wrote diagnostics to stderr" >&2
    cat -- "$stderr" >&2
    exit 1
  }
}

report_field() {
  local path="$1"
  local field="$2"
  sed -n "s/.*\"$field\": *\\([0-9][0-9]*\\).*/\\1/p" "$path" | head -n 1
}

report_string_field() {
  local path="$1"
  local field="$2"
  sed -n "s/.*\"$field\": *\"\\([^\"]*\\)\".*/\\1/p" "$path" | head -n 1
}

validate_report() {
  local name="$1"
  local path="$2"
  local rss_path="$3"
  local input="$4"
  local expected_iterations="$5"
  local phase="$6"
  local input_bytes
  input_bytes="$(wc -c < "$input")"
  local input_hash
  input_hash="$(sha256sum "$input" | awk '{print $1}')"
  [[ "$(report_field "$path" input_bytes)" == "$input_bytes" ]] ||
    { echo "$name input byte count mismatch" >&2; exit 1; }
  [[ "$(report_string_field "$path" input_sha256)" == "$input_hash" ]] ||
    { echo "$name input SHA-256 mismatch" >&2; exit 1; }
  grep -Eq '"schema"[[:space:]]*:[[:space:]]*1' "$path" || { echo "$name schema mismatch" >&2; exit 1; }
  grep -Eq '"rule_count"[[:space:]]*:[[:space:]]*8' "$path" || { echo "$name rule count mismatch" >&2; exit 1; }
  grep -Eq "\"phase\"[[:space:]]*:[[:space:]]*\"$phase\"" "$path" || { echo "$name missing $phase" >&2; exit 1; }
  grep -Eq "\"iterations\"[[:space:]]*:[[:space:]]*$expected_iterations" "$path" || {
    echo "$name iteration count mismatch" >&2
    exit 1
  }
  grep -Eq '"heap_alloc_peak_bytes"[[:space:]]*:[[:space:]]*[1-9]' "$path" ||
    { echo "$name missing heap peak" >&2; exit 1; }
  grep -Eq '"sys_peak_bytes"[[:space:]]*:[[:space:]]*[1-9]' "$path" ||
    { echo "$name missing runtime Sys peak" >&2; exit 1; }
  grep -Eq '"rss_supported"[[:space:]]*:[[:space:]]*true' "$rss_path" ||
    { echo "$name missing RSS support" >&2; exit 1; }
  grep -Eq '"rss_peak_bytes"[[:space:]]*:[[:space:]]*[1-9]' "$rss_path" ||
    { echo "$name missing RSS peak" >&2; exit 1; }
}

run_benchmark source-cold "$iterations" "$source_input"
run_benchmark source-warm "$iterations" -bench-stream "$source_input"
run_benchmark binary-cold "$binary_iterations" "$binary_input"

validate_report source-cold "$output_dir/source-cold.json" "$output_dir/source-cold.rss.json" \
  "$source_input" "$iterations" "cold-scan"
validate_report source-warm "$output_dir/source-warm.json" "$output_dir/source-warm.rss.json" \
  "$source_input" "$iterations" "warm-stream"
validate_report binary-cold "$output_dir/binary-cold.json" "$output_dir/binary-cold.rss.json" \
  "$binary_input" "$binary_iterations" "cold-scan"

grep -Eq '"phase"[[:space:]]*:[[:space:]]*"warm-stream".*"bytes_per_op"[[:space:]]*:[[:space:]]*0([,.])' "$output_dir/source-warm.json" ||
  { echo "source warm-stream allocated bytes" >&2; exit 1; }
grep -Eq '"phase"[[:space:]]*:[[:space:]]*"warm-stream".*"allocs_per_op"[[:space:]]*:[[:space:]]*0([,.])' "$output_dir/source-warm.json" ||
  { echo "source warm-stream allocated objects" >&2; exit 1; }
grep -Eq '"phase"[[:space:]]*:[[:space:]]*"cold-scan".*"matches"[[:space:]]*:[[:space:]]*[1-9]' "$output_dir/binary-cold.json" ||
  { echo "binary cold scan produced no matches" >&2; exit 1; }

rule_hashes=(
  "$(report_string_field "$output_dir/source-cold.json" rule_set_sha256)"
  "$(report_string_field "$output_dir/source-warm.json" rule_set_sha256)"
  "$(report_string_field "$output_dir/binary-cold.json" rule_set_sha256)"
)
[[ "${rule_hashes[0]}" == "${rule_hashes[1]}" && "${rule_hashes[0]}" == "${rule_hashes[2]}" ]] ||
  { echo "benchmark rule-set hashes disagree" >&2; exit 1; }

go_version="$("$go_executable" version | awk '{print $3}')"
goos="$("$go_executable" env GOOS)"
goarch="$("$go_executable" env GOARCH)"
source_hash="$(sha256sum "$source_input" | awk '{print $1}')"
binary_hash="$(sha256sum "$binary_input" | awk '{print $1}')"
rules_hash="$(sha256sum "$rules_path" | awk '{print $1}')"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$output_dir/manifest.json" <<JSON
{
  "schema": 1,
  "generated_at_utc": "$generated_at",
  "go_version": "$go_version",
  "cgo_enabled": "0",
  "goos": "$goos",
  "goarch": "$goarch",
  "iterations": $iterations,
  "binary_iterations": $binary_iterations,
  "source_input_bytes": $(wc -c < "$source_input"),
  "source_input_sha256": "$source_hash",
  "binary_input_bytes": $(wc -c < "$binary_input"),
  "binary_input_sha256": "$binary_hash",
  "rules_sha256": "$rules_hash",
  "rule_set_sha256": "${rule_hashes[0]}",
  "reports": ["source-cold.json", "source-warm.json", "binary-cold.json"],
  "rss_reports": ["source-cold.rss.json", "source-warm.rss.json", "binary-cold.rss.json"]
}
JSON

echo "real-corpus Linux benchmark passed"
echo "output_dir=$output_dir"
echo "source_bytes=$(wc -c < "$source_input") source_sha256=$source_hash"
echo "binary_bytes=$(wc -c < "$binary_input") binary_sha256=$binary_hash"
echo "source_cold_rss_peak_bytes=$(report_field "$output_dir/source-cold.rss.json" rss_peak_bytes)"
echo "source_warm_rss_peak_bytes=$(report_field "$output_dir/source-warm.rss.json" rss_peak_bytes)"
echo "binary_cold_rss_peak_bytes=$(report_field "$output_dir/binary-cold.rss.json" rss_peak_bytes)"
