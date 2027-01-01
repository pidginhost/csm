#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-portable}
artifacts="$PWD/production-results/$mode"
mkdir -p "$artifacts"
: > "$artifacts/tests.jsonl"
tags=yara,journal,bpf
pattern=.
packages=(./...)
required=scripts/production-required.json
case "$mode" in
  portable) ;;
  kernel)
    tags+=,nftkernel,kernelintegration
    required=scripts/kernel-required.json
    ;;
  *) echo "Unknown test mode: $mode" >&2; exit 1 ;;
esac
version=$(go list -m -f '{{.Version}}' github.com/VirusTotal/yara-x/go)
actual=$(pkg-config --modversion yara_x_capi)
[[ "$actual" == "${version#v}" ]]
grep -q -- "--branch $version " build/Dockerfile.builder
cpus=$(nproc 2>/dev/null || echo 2)
# -p bounds how many package binaries run at once. It was pinned at 2, which
# left the suite at about 1.5x parallelism: the package times sum to roughly
# 20 minutes against a 13 minute wall. Scale with the runner instead, capped
# so the deadline-sensitive tests (20ms alert batches, a 100ms /proc budget)
# keep CPU headroom rather than competing for it. Override to pin a value.
parallel=${CSM_TEST_PARALLEL_PACKAGES:-$(( cpus < 4 ? cpus : 4 ))}
{
  go version
  printf 'YARA-X C API %s\nTags %s\n' "$actual" "$tags"
  printf 'CPUs %s\nParallel packages %s\n' "$cpus" "$parallel"
  grep -m1 MemTotal /proc/meminfo 2>/dev/null || true
  uname -a
  git rev-parse HEAD
} > "$artifacts/engines.txt"
export CGO_ENABLED=1
export CGO_LDFLAGS="$(pkg-config --libs --static yara_x_capi)"
go run ./scripts/queuegate -manifest scripts/queue-inventory.json -mode "$mode" -base-required "$required" -required-out "$artifacts/queue-required.json"
required="$artifacts/queue-required.json"
chmod -R go-w configs
if [[ "$mode" == kernel ]]; then
  go run ./scripts/testgate -tags "$tags" -base-tags yara,journal,bpf -required "$required" -pattern-file "$artifacts/pattern.txt" -inventory "$artifacts/inventory.json" "${packages[@]}"
  pattern=$(cat "$artifacts/pattern.txt")
else
  go run ./scripts/testgate -tags "$tags" -run "$pattern" -inventory "$artifacts/inventory.json" "${packages[@]}"
fi
# Stream the machine-readable log to the artifact, not to the job log: the
# full -json transcript exceeds GitLab's 4 MB capture limit, which truncated
# the output exactly where a failure would be reported. Print the failures.
go_test() {
  local events=$1
  shift
  go test -json -race -count=1 -timeout=30m -tags "$tags" "$@" > "$artifacts/$events"
}
status=0
if [[ "$mode" == portable ]] && (( parallel > 2 )); then
  # internal/checks alone came close to the package timeout, so it runs in two
  # parts of similar length. The second takes every test, fuzz seed and example
  # the first does not match. Both count toward the package cap.
  first_part='^Test[P-R]'
  listed=$(go list -tags "$tags" "${packages[@]}")
  checks=$(grep '/internal/checks$' <<< "$listed")
  # go test starts packages in this order. These two are slow and late in the
  # alphabet, and would otherwise finish long after the rest.
  slow='/internal/(store|yara)$'
  mapfile -t rest < <(grep -E "$slow" <<< "$listed" || true; grep -vE "$slow|/internal/checks\$" <<< "$listed")
  go_test checks-1.jsonl -run "$first_part" "$checks" & first=$!
  go_test checks-2.jsonl -skip "$first_part" "$checks" & second=$!
  go_test rest.jsonl -p="$(( parallel - 2 ))" "${rest[@]}" || status=$?
  wait "$first" || status=$?
  wait "$second" || status=$?
  cat "$artifacts"/{rest,checks-1,checks-2}.jsonl > "$artifacts/tests.jsonl"
  rm "$artifacts"/{rest,checks-1,checks-2}.jsonl
else
  go_test tests.jsonl -p="$parallel" -run "$pattern" "${packages[@]}" || status=$?
fi
go run ./scripts/testgate -failures "$artifacts/tests.jsonl"
# Match the checkout's ownership before any early exit, so a root container run
# never leaves results the CI runner cannot collect or clean up on its next job.
chown -R --reference="$PWD" "$PWD/production-results" 2>/dev/null || true
[[ "$status" == 0 ]] || exit "$status"
go run ./scripts/testgate -inventory "$artifacts/inventory.json" -required "$required" -events "$artifacts/tests.jsonl"
