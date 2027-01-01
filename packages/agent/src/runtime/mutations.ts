/**
 * FIFO lock for operations that may change the same machine state.
 * Read-only calls remain parallel; mutating calls share one per-agent lane.
 */
type Waiter = {
  resolve: (release: () => void) => void;
  reject: (error: Error) => void;
  signal?: AbortSignal;
  onAbort?: () => void;
};

let locked = false;
const waiters: Waiter[] = [];

function abortError(signal?: AbortSignal): Error {
  return signal?.reason instanceof Error ? signal.reason : new Error('Mutation wait cancelled.');
}

function releaseNext(): void {
  while (waiters.length) {
    const waiter = waiters.shift()!;
    waiter.signal?.removeEventListener('abort', waiter.onAbort!);
    if (waiter.signal?.aborted) {
      waiter.reject(abortError(waiter.signal));
      continue;
    }
    waiter.resolve(makeRelease());
    return;
  }
  locked = false;
}

function makeRelease(): () => void {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    releaseNext();
  };
}

function acquire(signal?: AbortSignal): Promise<() => void> {
  if (signal?.aborted) return Promise.reject(abortError(signal));
  return new Promise((resolve, reject) => {
    const waiter: Waiter = { resolve, reject, signal };
    waiter.onAbort = () => {
      const index = waiters.indexOf(waiter);
      if (index >= 0) waiters.splice(index, 1);
      signal?.removeEventListener('abort', waiter.onAbort!);
      reject(abortError(signal));
    };
    if (!locked) {
      locked = true;
      resolve(makeRelease());
      return;
    }
    waiters.push(waiter);
    signal?.addEventListener('abort', waiter.onAbort, { once: true });
  });
}

export async function runExclusiveMutation<T>(task: () => T | Promise<T>, signal?: AbortSignal): Promise<T> {
  const release = await acquire(signal);
  try {
    if (signal?.aborted) throw abortError(signal);
    return await task();
  } finally {
    release();
  }
}

export function isMutatingTool(tool: string, args: Record<string, unknown> = {}): boolean {
  if (tool === 'run_command') return true;
  if (tool === 'edit_files') return args.dryRun === false;
  if (tool === 'worktrees') return args.action === 'create';
  if (tool === 'checks') return args.action === 'run';
  if (tool === 'gui_act' || tool === 'gui_run') return true;
  return /^(?:write|delete|remove|move|copy|create|install|uninstall|deploy|apply|update|set)_/i.test(tool);
}

export function isMutatingStep(step: { command?: unknown; tool?: unknown; args?: unknown }): boolean {
  if (typeof step.command === 'string') return true;
  if (typeof step.tool !== 'string') return false;
  const args = step.args && typeof step.args === 'object' ? step.args as Record<string, unknown> : {};
  return isMutatingTool(step.tool, args);
}
