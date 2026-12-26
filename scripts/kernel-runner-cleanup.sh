#!/usr/bin/env bash
# Free disk space on the test:kernel runner after a run.
#
#   scripts/kernel-runner-cleanup.sh csm-kernel:<job id>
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

if [[ "$image" != csm-kernel:?* ]]; then
  note "expected csm-kernel:<job id>, got '$image'; nothing removed"
  exit 0
fi

# The path scripts/go-linux.sh uses. The container wrote it as root, so the
# runner's own user cannot delete from it.
cache="${XDG_CACHE_HOME:-$HOME/.cache}/csm-linux/go-build"
size="$(du -sm "$cache" 2>/dev/null | cut -f1)"
if [[ "${size:-0}" -gt "${KERNEL_GO_CACHE_MAX_MB:-20000}" ]]; then
  note "emptying the Go build cache (${size} MB)"
  docker run --rm -v "$cache:/gocache" -e GOCACHE=/gocache "$image" go clean -cache || note "could not empty the Go build cache"
fi

docker image rm "$image" >/dev/null || note "could not remove $image"
docker builder prune --force --all --max-used-space 10gb >/dev/null || note "could not limit the Docker build cache"
exit 0
