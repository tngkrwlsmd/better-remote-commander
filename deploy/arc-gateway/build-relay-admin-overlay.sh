#!/bin/bash
# Reproducible minimal overlay of the verified deployed Relay image.
set -euo pipefail
cd "$(dirname "$0")/../.."
base=brc-relay-local:2.0.18-ui-restored-20261213
expected=sha256:303ab723c871d7470a87f1670f27f285c00755f7442f75eedcc01dc35f5ae7f7
tag=brc-relay-local:2.0.18-arc-admin-20261213
test "$(docker image inspect "$base" -f '{{.Id}}')" = "$expected"
context=$(mktemp -d)
cid=
cleanup(){ if [ -n "$cid" ]; then docker rm -v "$cid" >/dev/null; fi; rm -rf "$context"; }
trap cleanup EXIT
cid=$(docker create "$base")
docker cp "$cid:/app/dist/app.js" "$context/app.js"
docker rm -v "$cid" >/dev/null
cid=
python3 - "$context/app.js" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
source=Path('packages/relay/src/app.ts').read_text()
def replace(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
anchor="import * as adminPages from './pages/admin.js';"
new="import { arcAdminSummary,registerArcAdminRoutes } from './features/arc-admin.js';"
assert new in source
replace(anchor,anchor+'\n'+new)
a='usageSection(store, userId), store.activityState(userId).latestId'
b="usageSection(store, userId) + (process.env.BRC_ARC_ADMIN === '1' && userId === admin.id ? arcAdminSummary(store.db) : ''), store.activityState(userId).latestId"
assert b in source
replace(a,b)
start=source.index("  if (process.env.BRC_ARC_ADMIN === '1') registerArcAdminRoutes({")
end=source.index('  const renderSecurity = ',start)
hook=source[start:end]
replace('    const renderSecurity = (req, res, notice',hook+'    const renderSecurity = (req, res, notice')
s=s.replace('//# sourceMappingURL=app.js.map','')
p.write_text(s)
PY
"${NODE24:-$HOME/.nvm/versions/node/v24.24.0/bin/node}" --input-type=module - "$context" <<'JS'
import {stripTypeScriptTypes} from 'node:module';
import {readFileSync,writeFileSync} from 'node:fs';
const p=process.argv[2];
writeFileSync(p+'/arc-admin.js',stripTypeScriptTypes(readFileSync('packages/relay/src/features/arc-admin.ts','utf8'),{mode:'transform'}));
JS
cp deploy/arc-gateway/{manage,resolver}.mjs "$context/"
cat > "$context/Dockerfile" <<'EOF'
FROM brc-relay-local:2.0.18-ui-restored-20261213
COPY --chown=rdp:rdp app.js /app/dist/app.js
COPY --chown=rdp:rdp arc-admin.js /app/dist/features/arc-admin.js
COPY --chown=rdp:rdp manage.mjs resolver.mjs /app/dist/arc-registry/
RUN node --check /app/dist/app.js && node --check /app/dist/features/arc-admin.js && node --check /app/dist/arc-registry/manage.mjs
EOF
DOCKER_BUILDKIT=0 docker build --network none --memory 256m --cpuset-cpus 0 -t "$tag" "$context"
docker image inspect "$tag" --format '{{.Id}}'
