#!/usr/bin/env bash
# Free disk space on the test:kernel runner after a run.
#
#   scripts/kernel-runner-cleanup.sh "csm-kernel:$CI_JOB_ID"
#
# The runner keeps its disk between jobs. This removes the image the job built
# and limits the Docker build cache and the Go build cache. A problem is
# printed and never fails the job.
#
# Environment:
#   KERNEL_GO_CACHE_MAX_MB  empty the Go build cache above this size (default: 20000)
set -u

image="${1:-}"
note() { printf 'runner cleanup: %s\n' "$*" >&2; }

if [[ $# != 1 || ! ${CI_JOB_ID:-} =~ ^[1-9][0-9]*$ || "$image" != "csm-kernel:${CI_JOB_ID:-}" ]]; then
  note "expected the current job's kernel image; nothing removed"
  exit 0
fi

clean_go_cache() {
  local base="${XDG_CACHE_HOME:-${HOME:+$HOME/.cache}}" limit="${KERNEL_GO_CACHE_MAX_MB:-20000}"
  local cache="${base%/}/csm-linux/go-build" usage size
  if [[ "$base" != /* || ! -d "$cache" || -L "$cache" || -L "${base%/}/csm-linux" ]]; then
    note "Go build cache unavailable"
    return
  fi
  # Use test for decimal comparisons. Bash arithmetic evaluates variable
  # names and expressions in the runner's environment.
  if ! [ "$limit" -ge 0 ] 2>/dev/null; then
    note "invalid KERNEL_GO_CACHE_MAX_MB"
    return
  fi

  # go-linux.sh runs as root in the container. Host du can report a partial
  # size and fail if the runner cannot read a subdirectory.
  local run=(docker run --rm --pull=never -v "$cache:/gocache" -e GOCACHE=/gocache "$1")
  if ! usage=$(du -sm "$cache" 2>/dev/null) && ! usage=$("${run[@]}" du -sm /gocache); then
    note "could not measure the Go build cache"
    return
  fi
  size=${usage%%[[:space:]]*}
  if [ "$size" -gt "$limit" ]; then
    note "emptying the Go build cache ($size MB)"
    "${run[@]}" go clean -cache || note "could not empty the Go build cache"
  fi
}

# after_script runs even if the build failed. Require both the job tag and
# the build label, then use the immutable ID even if the tag moves.
if id=$(docker image ls --quiet --no-trunc --filter "label=csm.kernel.job=$CI_JOB_ID" "$image") &&
    [[ "$id" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  clean_go_cache "$id"
  docker image rm --no-prune "$id" >/dev/null || note "could not remove $image"
else
  note "could not verify the local image for this job"
fi

docker builder prune --force --all --max-used-space 10gb >/dev/null || note "could not limit the Docker build cache"
exit 0
