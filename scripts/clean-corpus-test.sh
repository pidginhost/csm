#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

output="${CSM_CORPUS_REPORT_DIR:-$PWD/corpus-results}"
mkdir -p "$output" .cache
output=$(cd "$output" && pwd)
# Old local reports must never satisfy the current run after a missing test.
for report in yara.json yaml.json phptaint.json jstaint.json phpcontent.json phptaint-libraries.json yara-response.json \
    manifest.json inventory.json libraries.json engines.txt tests.jsonl; do
    : > "$output/$report"
done
stage=$(mktemp -d "$PWD/.cache/clean-corpus.XXXXXX")
trap 'rm -rf "$stage"' EXIT

expected=$(go list -m -f '{{.Version}}' github.com/VirusTotal/yara-x/go)
actual=$(pkg-config --modversion yara_x_capi)
[[ "v$actual" = "$expected" ]] || { echo "YARA-X C library $actual differs from Go module $expected" >&2; exit 1; }
grep -Fq -- "--branch $expected" build/Dockerfile.builder || { echo "YARA-X builder pin differs" >&2; exit 1; }
{
    go version
    echo "YARA-X C library: $actual"
    go list -m github.com/VirusTotal/yara-x/go github.com/VKCOM/php-parser github.com/tdewolff/parse/v2
    git rev-parse HEAD
} > "$output/engines.txt"

cache="${CSM_CORPUS_ARCHIVE_CACHE:-.cache/clean-corpus-archives}"
go run ./scripts/clean-corpus --cache "$cache" --destination "$stage/corpus" --output "$output"
go run ./scripts/clean-corpus --libraries --manifest scripts/clean-corpus/libraries.json \
    --cache "$cache" --destination "$stage/libraries" --output "$output"
export CSM_CORPUS_REQUIRED=1 CSM_CORPUS_REPORT_DIR="$output"
export YARA_FP_CORPUS="$stage/corpus" PHPTAINT_CORPUS="$stage/corpus" CSM_JSTAINT_CORPUS="$stage/corpus" PHPCONTENT_CORPUS="$stage/corpus"
export PHPTAINT_LIBRARIES="$stage/libraries"
chmod -R go-w configs
export CGO_LDFLAGS="$(pkg-config --libs --static yara_x_capi)"
# go test succeeds when a test is missing or skipped. Use the same list
# to select tests and to require a pass from each package.
required=(
    corpusgate.TestPreparePinnedCorpus
    corpusgate.TestReportRejectsBadDetectorAndMissingInput
    yara.TestRepositoryRulesAgainstCleanCorpus
    yara.TestCleanCorpusGateRejectsAlwaysMatchingRule
    signatures.TestRepositoryYAMLRulesAgainstCleanCorpus
    signatures.TestYAMLGatesSoundOnCleanCorpus
    signatures.TestCleanCorpusGateRejectsAlwaysMatchingRule
    phptaint.TestCorpusGate
    jstaint.TestCorpusGate
    checks.TestPHPContentAgainstCleanCorpus
    checks.TestDecidePHPTaint
    checks.TestYARASnapshotJudge
    checks.TestPHPTaintDropperShapesWithoutYARA
    checks.TestPHPTaintProductionShapesWithoutYARA
    checks.TestPHPTaintLibraryInventory
    checks.TestPHPTaintLibraryCorpus
    checks.TestPHPTaintUnresolvedShapesWithShippedRules
    checks.TestYARAResponseAgainstCleanCorpus
)
tests=("${required[@]#*.}")
pattern=$(IFS='|'; echo "${tests[*]}")
go test -json -count=1 -timeout=30m -tags yara \
    ./internal/corpusgate ./internal/yara ./internal/signatures ./internal/phptaint ./internal/jstaint ./internal/checks \
    -run "^($pattern)$" | tee "$output/tests.jsonl"
jq -es --args '
    [.[] | select(.Action == "pass" and .Test) | (.Package | split("/")[-1]) + "." + .Test] as $passed
    | $ARGS.positional - $passed
    | if length == 0 then true else error("missing test passes: " + join(", ")) end
' "${required[@]}" < "$output/tests.jsonl" > /dev/null
for engine in yara yaml phptaint jstaint phpcontent phptaint-libraries yara-response; do
    [[ -s "$output/$engine.json" ]]
done
