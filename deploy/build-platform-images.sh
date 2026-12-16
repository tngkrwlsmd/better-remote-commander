#!/usr/bin/env bash
# Build immutable images from a single committed source tree. Does not deploy.
set -euo pipefail
umask 077
root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$root"
test -z "$(git status --porcelain)" || { echo 'Commit/review the source changes before building.' >&2; exit 1; }
exec 9>"$(git rev-parse --path-format=absolute --git-common-dir)/brc-platform-build.lock"
flock -n 9 || { echo 'A platform build is already running.' >&2; exit 1; }
revision="$(git rev-parse HEAD)"
tree="$(git rev-parse HEAD^{tree})"
short="$(git rev-parse --short=12 HEAD)"
work="$(mktemp -d /tmp/brc-platform-build-XXXXXXXX)"
context="$work/context"
trap 'rm -rf --one-file-system -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
python3 "$root/scripts/mark-workspace.py" "$(realpath "$work")" platform-build "$$"
mkdir "$context"
git archive "$revision" | tar -xf - -C "$context"
build() {
  docker build --memory 480m --memory-swap 1g --cpu-period 100000 --cpu-quota 100000 \
    --build-arg "SOURCE_REVISION=$revision" --build-arg "SOURCE_TREE=$tree" \
    -f "$context/$1" -t "$2" "$context"
  docker image inspect --format '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "io.brc.source.tree"}}' "$2"
}
case "${1:-all}" in
  brc) build packages/relay/Dockerfile "brc-relay-local:git-$short";;
  arc) build deploy/arc-gateway/Dockerfile "arc-relay-local:git-$short";;
  all) build packages/relay/Dockerfile "brc-relay-local:git-$short"; build deploy/arc-gateway/Dockerfile "arc-relay-local:git-$short";;
  *) echo 'Usage: deploy/build-platform-images.sh [brc|arc|all]' >&2; exit 2;;
esac
