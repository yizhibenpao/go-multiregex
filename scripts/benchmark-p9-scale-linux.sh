#!/usr/bin/env bash
set -euo pipefail

iterations="${ITERATIONS:-20}"
sample_ms="${RSS_SAMPLE_MS:-10}"
go_executable="${GO_EXECUTABLE:-go}"
counts_csv="${COUNTS:-1000,10000,20000}"
modes_csv="${MODES:-byte,utf8}"
output_dir="${OUTPUT_DIR:-}"

usage() {
  echo "usage: ITERATIONS=N RSS_SAMPLE_MS=N COUNTS=1000,10000,20000 MODES=byte,utf8 OUTPUT_DIR=DIR $0" >&2
}

is_positive_integer() {
  [[ "$1" =~ ^[0-9]+$ ]] && (( 1 <= 10#$1 && 10#$1 <= 1000000 ))
}

if ! is_positive_integer "$iterations" ||
  ! [[ "$sample_ms" =~ ^[0-9]+$ ]] ||
  (( sample_ms < 1 || sample_ms > 1000 )); then
  usage
  exit 2
fi

IFS=',' read -r -a counts <<< "$counts_csv"
IFS=',' read -r -a modes <<< "$modes_csv"
if (( ${#counts[@]} == 0 || ${#modes[@]} == 0 )); then
  usage
  exit 2
fi
for count in "${counts[@]}"; do
  is_positive_integer "$count" || { echo "invalid rule count: $count" >&2; exit 2; }
  (( count <= 20000 )) || { echo "rule count exceeds 20000: $count" >&2; exit 2; }
done
for mode in "${modes[@]}"; do
  case "$mode" in
    byte|utf8) ;;
    *) echo "invalid mode: $mode" >&2; exit 2 ;;
  esac
done

script_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
module_root="$(cd -- "${script_root}/.." && pwd -P)"

if [[ -z "$output_dir" ]]; then
  output_dir="$(mktemp -d "${TMPDIR:-/tmp}/acregexp-p9-scale-linux-XXXXXX")"
else
  output_dir="$(mkdir -p -- "$output_dir" && cd -- "$output_dir" && pwd -P)"
  if [[ -n "$(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "OUTPUT_DIR must be empty: $output_dir" >&2
    exit 2
  fi
fi
mkdir -p -- "$output_dir"

cli_path="$output_dir/acregexp"
runner_path="$output_dir/acregexp-rssrunner"
(
  cd -- "$module_root"
  CGO_ENABLED=0 "$go_executable" build -buildvcs=false -o "$cli_path" ./cmd/acregexp
  CGO_ENABLED=0 "$go_executable" build -buildvcs=false -o "$runner_path" ./cmd/acregexp/rssrunner
)

write_rules() {
  local path="$1"
  local count="$2"
  local mode="$3"
  local input_mode=0
  local prefix=''
  if [[ "$mode" == utf8 ]]; then
    input_mode=1
    prefix='字'
  fi

  {
    printf '{\n  "rules": [\n'
    for ((i = 0; i < count; i++)); do
      token="$(printf '%05d' "$i")"
      case $((i % 5)) in
        0) expr="${prefix}lit${token}" ;;
        1) expr="${prefix}pre${token}[ab]" ;;
        2) expr="(?:${prefix}alt${token}[ab]|${prefix}alt${token}[cd])" ;;
        3) expr="[0-9]{0,3}${prefix}rep${token}[a-z]+" ;;
        *) expr="${prefix}dot${token}.*?[ab]" ;;
      esac
      comma=','
      (( i + 1 == count )) && comma=''
      printf '    {"ID":%d,"Name":"mixed-%d","Expr":"%s","Priority":%d}%s\n' \
        "$((i + 1))" "$i" "$expr" "$((-i))" "$comma"
    done
    printf '  ],\n'
    printf '  "options":{"InputMode":%d,"MatchMode":1,"EnableWM":true,"EnableDFA":true,\n' \
      "$input_mode"
    printf '    "Limits":{"MaxACBytes":8388608,"MaxDFAStates":128,"MaxDFABytes":262144}}\n'
    printf '}\n'
  } > "$path"
}

write_input() {
  local path="$1"
  local mode="$2"
  local block
  if [[ "$mode" == utf8 ]]; then
    block=$'xxx 字lit00000 xxx 字pre00001a xxx 字alt00002d 12字rep00003tail xxx 字dot00004--b xxx\n'
  else
    block=$'xxx lit00000 xxx pre00001a xxx alt00002d 12rep00003tail xxx dot00004--b xxx\n'
  fi
  : > "$path"
  for _ in $(seq 1 1400); do
    printf '%s' "$block" >> "$path"
  done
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

require_positive_field() {
  local path="$1"
  local field="$2"
  grep -Eq "\"$field\"[[:space:]]*:[[:space:]]*[1-9]" "$path" ||
    { echo "missing positive $field in $path" >&2; exit 1; }
}

validate_report() {
  local name="$1"
  local report="$2"
  local rss_report="$3"
  local input="$4"
  local count="$5"
  local mode="$6"
  local input_bytes
  input_bytes="$(wc -c < "$input")"
  local input_hash
  input_hash="$(sha256sum "$input" | awk '{print $1}')"
  [[ "$(report_field "$report" input_bytes)" == "$input_bytes" ]] ||
    { echo "$name input byte count mismatch" >&2; exit 1; }
  [[ "$(report_string_field "$report" input_sha256)" == "$input_hash" ]] ||
    { echo "$name input SHA-256 mismatch" >&2; exit 1; }
  grep -Eq '"schema"[[:space:]]*:[[:space:]]*1' "$report" ||
    { echo "$name schema mismatch" >&2; exit 1; }
  grep -Eq "\"rule_count\"[[:space:]]*:[[:space:]]*$count" "$report" ||
    { echo "$name rule count mismatch" >&2; exit 1; }
  local expected_input_mode=0
  [[ "$mode" == utf8 ]] && expected_input_mode=1
  grep -Eq "\"InputMode\"[[:space:]]*:[[:space:]]*$expected_input_mode" "$report" ||
    { echo "$name input mode mismatch" >&2; exit 1; }
  require_positive_field "$report" matches
  for phase in compile cold-scan; do
    grep -Eq "\"phase\"[[:space:]]*:[[:space:]]*\"$phase\"" "$report" ||
      { echo "$name missing $phase" >&2; exit 1; }
    require_positive_field "$report" p50_ns
    require_positive_field "$report" p95_ns
    require_positive_field "$report" p99_ns
  done
  require_positive_field "$report" heap_alloc_peak_bytes
  require_positive_field "$report" sys_peak_bytes
  grep -Eq '"rss_supported"[[:space:]]*:[[:space:]]*true' "$rss_report" ||
    { echo "$name missing RSS support" >&2; exit 1; }
  require_positive_field "$rss_report" rss_peak_bytes
}

manifest_entries=()
for mode in "${modes[@]}"; do
  for count in "${counts[@]}"; do
    name="mixed-$mode-$count"
    rules_path="$output_dir/$name.rules.json"
    input_path="$output_dir/$name.input"
    report_path="$output_dir/$name.json"
    rss_report_path="$output_dir/$name.rss.json"
    stderr_path="$output_dir/$name.stderr"
    runner_stdout_path="$output_dir/$name.runner.stdout"

    write_rules "$rules_path" "$count" "$mode"
    write_input "$input_path" "$mode"
    if ! "$runner_path" \
      -stdout "$report_path" \
      -stderr "$stderr_path" \
      -report "$rss_report_path" \
      -sample-ms "$sample_ms" \
      -- "$cli_path" -rules "$rules_path" -bench "$iterations" "$input_path" \
      > "$runner_stdout_path"; then
      echo "$name benchmark failed" >&2
      [[ ! -s "$stderr_path" ]] || cat -- "$stderr_path" >&2
      exit 1
    fi
    [[ ! -s "$stderr_path" ]] || {
      echo "$name benchmark wrote diagnostics to stderr" >&2
      cat -- "$stderr_path" >&2
      exit 1
    }
    validate_report "$name" "$report_path" "$rss_report_path" "$input_path" "$count" "$mode"

    report_rule_hash="$(report_string_field "$report_path" rule_set_sha256)"
    rules_hash="$(sha256sum "$rules_path" | awk '{print $1}')"
    input_hash="$(sha256sum "$input_path" | awk '{print $1}')"
    rss_peak="$(report_field "$rss_report_path" rss_peak_bytes)"
    manifest_entries+=("{\"name\":\"$name\",\"mode\":\"$mode\",\"rule_count\":$count,\"rules_sha256\":\"$rules_hash\",\"input_sha256\":\"$input_hash\",\"rule_set_sha256\":\"$report_rule_hash\",\"report\":\"$name.json\",\"rss_report\":\"$name.rss.json\",\"rss_peak_bytes\":$rss_peak}")
  done
done

go_version="$("$go_executable" version | awk '{print $3}')"
goos="$("$go_executable" env GOOS)"
goarch="$("$go_executable" env GOARCH)"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
{
  printf '{\n'
  printf '  "schema":1,\n'
  printf '  "generated_at_utc":"%s",\n' "$generated_at"
  printf '  "go_version":"%s",\n' "$go_version"
  printf '  "cgo_enabled":"0",\n'
  printf '  "goos":"%s",\n' "$goos"
  printf '  "goarch":"%s",\n' "$goarch"
  printf '  "iterations":%d,\n' "$iterations"
  printf '  "rss_sample_ms":%d,\n' "$sample_ms"
  printf '  "counts":[%s],\n' "$(IFS=,; echo "${counts[*]}")"
  printf '  "modes":['
  for ((i = 0; i < ${#modes[@]}; i++)); do
    (( i != 0 )) && printf ','
    printf '"%s"' "${modes[$i]}"
  done
  printf '],\n  "entries":[\n'
  for ((i = 0; i < ${#manifest_entries[@]}; i++)); do
    (( i != 0 )) && printf ',\n'
    printf '    %s' "${manifest_entries[$i]}"
  done
  printf '\n  ]\n}\n'
} > "$output_dir/manifest.json"

echo "P9 scale Linux benchmark passed"
echo "output_dir=$output_dir"
echo "counts=$counts_csv modes=$modes_csv iterations=$iterations"
