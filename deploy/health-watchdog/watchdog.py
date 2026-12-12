#!/usr/bin/env python3
"""Restart only listed, running, unhealthy Docker containers; bounded attempts."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

NAMES = ('better-remote-commander-relay-1', 'arc-oauth-gateway',
         'arc-emulator-oauth-gateway')
COOLDOWN = 600
WINDOW = 3600
MAX_ATTEMPTS = 3

def docker(*args, timeout=15):
    return subprocess.run(['/usr/bin/docker', *args], check=True,
                          capture_output=True, text=True, timeout=timeout).stdout

def run(names, state_dir):
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state_dir / 'lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        path = state_dir / 'attempts.json'
        # Corrupt state must fail closed rather than clear the restart budget.
        state = json.loads(path.read_text()) if path.exists() else {}
        if not isinstance(state, dict):
            raise ValueError('invalid restart history')
        for name in names:
            try:
                info = json.loads(docker('inspect', name))[0]['State']
            except (subprocess.SubprocessError, ValueError, KeyError, IndexError):
                print(f'{name}: status unavailable; skipping', flush=True)
                continue
            if not info.get('Running') or info.get('Health', {}).get('Status') != 'unhealthy':
                print(f'{name}: no recovery needed', flush=True)
                continue
            now = time.time()
            attempts = state.get(name, [])
            if not isinstance(attempts, list) or any(not isinstance(x, (int, float)) for x in attempts):
                raise ValueError('invalid restart history')
            attempts = [x for x in attempts if x >= now - WINDOW]
            if len(attempts) >= MAX_ATTEMPTS or (attempts and now - max(attempts) < COOLDOWN):
                print(f'{name}: restart budget/cooldown active', flush=True)
                continue
            state[name] = attempts + [now]
            tmp = state_dir / 'attempts.tmp'
            with tmp.open('w') as out:
                os.fchmod(out.fileno(), 0o600)
                json.dump(state, out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, path)
            try:
                docker('restart', '-t', '10', name, timeout=35)
                print(f'{name}: restarted after unhealthy status', flush=True)
            except subprocess.SubprocessError:
                print(f'{name}: restart attempt failed', flush=True)

if __name__ == '__main__':
    if sys.argv[1:] == ['--test-container']:
        run(('brc-watchdog-test',), Path('/var/lib/brc-watchdog-test'))
    elif not sys.argv[1:]:
        run(NAMES, Path('/var/lib/brc-health-watchdog'))
    else:
        raise SystemExit('invalid arguments')
