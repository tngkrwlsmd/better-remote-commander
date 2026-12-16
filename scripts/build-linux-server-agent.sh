#!/usr/bin/env bash
# Build a CPU-only Linux server package from a clean committed source.
set -euo pipefail
umask 077
test "$#" -eq 2 || { echo 'Usage: build-linux-server-agent.sh OUTPUT_DIRECTORY MODEL_ASSET_DIRECTORY' >&2; exit 2; }
root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
dest="$(realpath "$1")"
model="$(realpath "$2")"
test -d "$dest" && test -d "$model"
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test "$(node -p "process.versions.node.split('.')[0]")" = 24
cd "$root"
test -z "$(git status --porcelain)" || { echo 'Review and commit the source before building.' >&2; exit 1; }
exec 9>>"$(git rev-parse --path-format=absolute --git-common-dir)/brc-platform-build.lock"
flock -n 9 || { echo 'A deployment/build is already running.' >&2; exit 1; }
revision="$(git rev-parse HEAD)"
short="$(git rev-parse --short=12 HEAD)"
work="$(mktemp -d "$HOME/.brc-server-build.XXXXXXXX")"
out=""
trap 'rm -rf --one-file-system -- "$work"; if test -n "$out"; then rm -f -- "$out/brc-agent-Linux-x64-server.tar.gz" "$out/SHA256SUMS.txt"; rmdir -- "$out" 2>/dev/null || true; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
python3 "$root/scripts/mark-workspace.py" "$(realpath "$work")" server-build "$$"
mkdir "$work/src" "$work/extracted"
git archive "$revision" | tar -xf - -C "$work/src"
cd "$work/src"
pnpm install --frozen-lockfile
pnpm --filter brc-agent... build
pnpm --filter brc-agent --prod deploy --legacy .agent-package
GITHUB_SHA="$revision" BRC_AGENT_PROFILE=linux-server-cpu BRC_AGENT_MODEL_HOME="$model" node scripts/bundle-agent.mjs
tar -czf "$work/brc-agent-Linux-x64-server.tar.gz" -C .agent-package .
python3 - "$work" <<'PY'
import sys,tarfile
from pathlib import Path
w=Path(sys.argv[1]); r=w/'extracted'
with tarfile.open(w/'brc-agent-Linux-x64-server.tar.gz','r:gz') as a:a.extractall(r,filter='data')
for p in r.rglob('*'):
    if p.is_symlink() and not p.resolve(strict=True).is_relative_to(r):
        raise RuntimeError('Non-portable package link')
PY
"$work/extracted/runtime/node" "$work/extracted/dist/cli.js" --version
"$work/extracted/brc-agent" --help > /dev/null
"$work/extracted/runtime/node" --max-old-space-size=192 scripts/verify-server-agent.mjs "$work/extracted" "$model"
(cd "$work"; sha256sum brc-agent-Linux-x64-server.tar.gz > SHA256SUMS.txt; sha256sum -c SHA256SUMS.txt)
result="$dest/$short-server"
mkdir "$result"
out="$result"
install -m 0644 "$work/brc-agent-Linux-x64-server.tar.gz" "$work/SHA256SUMS.txt" "$out/"
(cd "$out"; sha256sum -c SHA256SUMS.txt)
out=""
printf 'Verified result: %s\n' "$result"
