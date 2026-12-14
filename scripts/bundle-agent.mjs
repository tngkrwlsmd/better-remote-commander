import { writeFile, access } from 'node:fs/promises';
import { join } from 'node:path';
const root = '.agent-package';
await access(join(root,'dist','cli.js'));
const windows = process.platform === 'win32';
const launch = windows
  ? '@echo off\r\nnode "%~dp0dist\\cli.js" %*\r\nif errorlevel 1 pause\r\n'
  : '#!/bin/sh\nexec node "$(dirname "$0")/dist/cli.js" "$@"\n';
await writeFile(join(root,windows?'brc-agent.cmd':'brc-agent'),launch,{mode:0o755,flag:'wx'});
const review = windows
  ? '@echo off\r\nnode "%~dp0dist\\cli.js" --review-model\r\npause\r\n'
  : '#!/bin/sh\nexec node "$(dirname "$0")/dist/cli.js" --review-model\n';
await writeFile(join(root,windows?'review-model.cmd':'review-model'),review,{mode:0o755,flag:'wx'});
await writeFile(join(root,'REVISION'),process.env.GITHUB_SHA+'\n',{flag:'wx'});
