#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 [--output-dir DIR] [--sample-ms N] -- COMMAND [ARGS...]" >&2
  exit 2
fi

script_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
module_root="$(cd -- "${script_root}/.." && pwd -P)"
output_dir="$(mktemp -d "${TMPDIR:-/tmp}/acregexp-rss-XXXXXX")"
sample_ms="${RSS_SAMPLE_MS:-10}"
command=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 ]] || { echo "--output-dir requires a value" >&2; exit 2; }
      output_dir="$2"
      mkdir -p -- "$output_dir"
      shift 2
      ;;
    --sample-ms)
      [[ $# -ge 2 ]] || { echo "--sample-ms requires a value" >&2; exit 2; }
      sample_ms="$2"
      shift 2
      ;;
    --)
      shift
      command=("$@")
      break
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ${#command[@]} -eq 0 ]]; then
  echo "missing command after --" >&2
  exit 2
fi
if [[ ! "$sample_ms" =~ ^[0-9]+$ ]] || (( sample_ms < 1 || sample_ms > 1000 )); then
  echo "sample interval must be 1..1000 milliseconds" >&2
  exit 2
fi
if [[ -e "$output_dir/stdout" || -e "$output_dir/stderr" || -e "$output_dir/report.json" ]]; then
  echo "output directory already contains rssrunner outputs: $output_dir" >&2
  exit 2
fi

runner="$output_dir/acregexp-rssrunner"
(
  cd -- "$module_root"
  CGO_ENABLED=0 go build -o "$runner" ./cmd/acregexp/rssrunner
)

set +e
"$runner" \
  -stdout "$output_dir/stdout" \
  -stderr "$output_dir/stderr" \
  -report "$output_dir/report.json" \
  -sample-ms "$sample_ms" \
  -- "${command[@]}"
code=$?
set -e

cat -- "$output_dir/report.json"
if [[ -s "$output_dir/stderr" ]]; then
  cat -- "$output_dir/stderr" >&2
fi
echo "output_dir=$output_dir" >&2
exit "$code"
