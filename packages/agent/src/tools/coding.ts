import { z } from 'zod';
import { zodToJsonSchema } from '../core/utils/tool-json-schema.js';
import { CORE_AGENT_TOOL_NAMES, type ToolResult } from 'brc-shared';
import type { ToolDefinition } from '../core/tool-definitions.js';
import { handleStartSearch } from '../core/handlers/search-handlers.js';
import { StartSearchArgsSchema } from '../core/tools/schemas.js';
import { AgentError, result } from '../runtime/errors.js';
import { discoverChecks, runProjectChecks } from '../runtime/harness.js';
import { gatherContext } from '../runtime/project-context.js';
import { GitDiffArgsSchema, GitLogArgsSchema, handleGitStatus, handleGitDiff, handleGitLog, handleRunCommand, RunCommandArgsSchema } from './brc-tools.js';
import { findSymbols, projectMap } from './coding-tools.js';
import {
  CancelJobArgsSchema, GetJobArgsSchema, ListJobsArgsSchema, SpawnJobArgsSchema, WaitJobsArgsSchema,
  handleSpawnJob, handleWaitJobs, handleGetJob, handleListJobs, handleCancelJob,
} from './jobs.js';
import { WorkspaceBatchSchema, workspaceBatch } from './workspace-batch.js';
import { buildWorktreeToolDefinition, handleWorktrees } from './worktrees.js';
import { DirectCommandSchema, handleDirectCommand } from './direct-command.js';
import { commandSessionSchema, handleCommandSession } from './command-session.js';
import { GuiActArgsSchema, GuiObserveArgsSchema, GuiRunArgsSchema, handleGuiAct, handleGuiObserve, handleGuiRun } from './gui-tools.js';

const PathSchema = z.object({ path: z.string().min(1) });
const ContextSchema = PathSchema.extend({
  focus: z.string().optional(),
  maxChars: z.number().int().min(4000).max(48000).default(24000),
  layoutLimit: z.number().int().min(0).max(100).default(30),
});
const SearchSchema = StartSearchArgsSchema.omit({ wait: true, searchType: true, pattern: true }).extend({
  action: z.enum(['text', 'files', 'symbols']),
  query: z.string().min(1).max(200),
  literalSearch: z.boolean().default(true),
  maxFiles: z.number().int().min(1).max(150).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});
const ReadSchema = PathSchema.extend({
  files: WorkspaceBatchSchema.shape.reads.removeDefault().min(1),
  maxChars: WorkspaceBatchSchema.shape.maxChars,
}).strict();
const GitSchema = GitDiffArgsSchema.merge(GitLogArgsSchema).extend({
  action: z.enum(['status', 'diff', 'log']),
});
const JobsSchema = SpawnJobArgsSchema.merge(WaitJobsArgsSchema).merge(ListJobsArgsSchema).merge(CancelJobArgsSchema).extend({
  action: z.enum(['start', 'wait', 'get', 'list', 'cancel']),
  id: GetJobArgsSchema.shape.id.optional(),
  step_offset: GetJobArgsSchema.shape.step_offset,
  step_limit: GetJobArgsSchema.shape.step_limit,
  timeout_ms: z.number().int().min(0).optional(),
  output_chars: z.number().int().min(200).max(50000).optional(),
});
const CommandAction = z.enum(['run', 'start_session', 'session_command', 'close_session']).default('run');
const CommandToolSchema = RunCommandArgsSchema.partial().extend({
  action: CommandAction,
  program: DirectCommandSchema.shape.program.optional(),
  argv: DirectCommandSchema.shape.argv.optional(),
  sessionId: commandSessionSchema.shape.sessionId,
});

async function runCommand(raw: Record<string, unknown>): Promise<ToolResult> {
  const { action, ...args } = raw;
  const mode = CommandAction.parse(action);
  if (mode !== 'run') {
    if (args.program !== undefined || args.argv !== undefined || args.shell !== undefined || args.raw !== undefined)
      throw new AgentError('INVALID_ARGUMENT', 'Session actions accept a PowerShell command or session ID as applicable.');
    return handleCommandSession({ ...args, action: mode });
  }
  if (args.sessionId !== undefined || (args.program === undefined && args.argv !== undefined))
    throw new AgentError('INVALID_ARGUMENT', 'Use session_command for a session ID, and provide program with argv.');
  if (args.program !== undefined) {
    if (args.command !== undefined || args.shell !== undefined || args.raw !== undefined)
      throw new AgentError('INVALID_ARGUMENT', 'Direct execution accepts program and argv without command, shell, or raw.');
    return handleDirectCommand(args);
  }
  return handleRunCommand(args) as Promise<ToolResult>;
}

const jobStepNames = new Set<string>(CORE_AGENT_TOOL_NAMES.filter(name => name !== 'jobs'));
const ChecksSchema = PathSchema.extend({
  action: z.enum(['discover', 'preview', 'run']),
  scripts: z.array(z.string().regex(/^[A-Za-z0-9_.:-]+$/)).min(1).max(5).optional(),
}).superRefine((a, ctx) => {
  if (a.action !== 'discover' && !a.scripts) {
    ctx.addIssue({ code: 'custom', path: ['scripts'], message: 'Select one to five check names returned by discover.' });
  }
});

type Handler = (args: Record<string, unknown>) => Promise<ToolResult>;
type Entry = { definition: ToolDefinition; handler: Handler };

function tool(name: string, description: string, schema: z.ZodTypeAny, handler: Handler, readOnly = false): Entry {
  const inputSchema = { ...zodToJsonSchema(schema), type: 'object' } as ToolDefinition['inputSchema'];
  return { definition: { name, description, inputSchema, annotations: { title: name, readOnlyHint: readOnly } }, handler };
}

export const codingTools: readonly Entry[] = [
  tool('project_context', 'Read scoped project instructions, package scripts, editor settings and a compact file layout. Set layoutLimit to zero to skip the layout.', ContextSchema, async raw => {
    const a = ContextSchema.parse(raw);
    const context = await gatherContext(a.path, a.focus, a.maxChars);
    if (!a.layoutLimit) return result(context);
    const layout = await projectMap({ path: context.root, limit: a.layoutLimit });
    return result({ ...context, layout: layout.structuredContent });
  }, true),
  tool('search', 'Find text, filenames or symbol declarations in a project. Select text, files or symbols and pass a query. Text searches are literal by default.', SearchSchema, async raw => {
    const a = SearchSchema.parse(raw);
    if (a.action === 'symbols') {
      return findSymbols({ path: a.path, query: a.query, maxFiles: a.maxFiles, limit: a.limit });
    }
    return handleStartSearch({ ...a, pattern: a.query, searchType: a.action === 'files' ? 'files' : 'content', wait: true, literalSearch: a.literalSearch ?? true }) as Promise<ToolResult>;
  }, true),
  tool('read_files', 'Read UTF-8 file ranges with zero-based offsets. Copy nextRange into files to resume a clipped read. Returns whole-file SHA-256 values for edit_files.', ReadSchema, async raw => {
    const { path, files, maxChars } = ReadSchema.parse(raw);
    const output = await workspaceBatch({ path, reads: files, maxChars });
    const { root, reads, readsSkipped } = output.structuredContent ?? {};
    return reads ? result({ root, files: reads, filesSkipped: readsSkipped }, !!output.isError) : output;
  }, true),
  tool('edit_files', 'Preview or apply exact, hash-checked edits across files. Use line_range to scope a replacement. Pass dryRun:false to apply; expected_sha256:null creates a new file. Parent directories must exist.', WorkspaceBatchSchema, workspaceBatch),
  tool('git', 'Inspect repository status, diff or history. Select status, diff or log and pass the repository path.', GitSchema, async raw => {
    const { action, ...args } = GitSchema.parse(raw);
    const handler = { status: handleGitStatus, diff: handleGitDiff, log: handleGitLog }[action];
    return handler(args) as Promise<ToolResult>;
  }, true),
  tool('run_command', 'Execute a command in an allowed directory. Pass command for shell syntax, or program and argv for a direct executable launch. On Windows, start_session opens an isolated PowerShell session, session_command runs in an existing sessionId, and close_session ends it. Use jobs for long non-interactive tasks.', CommandToolSchema, runCommand),
  tool('jobs', 'Manage background work on the target device. Select start, wait, get, list or cancel. Use group or id to coordinate jobs, and cwd to select the worker checkout.', JobsSchema, async raw => {
    const action = JobsSchema.shape.action.parse(raw.action);
    if (action === 'start') {
      const start = SpawnJobArgsSchema.parse(raw);
      const unknown = start.steps?.find(step => 'tool' in step && !jobStepNames.has(step.tool));
      if (unknown) throw new AgentError('UNKNOWN_TOOL', 'Job steps must use a current device tool other than jobs.');
    }
    const handler = { start: handleSpawnJob, wait: handleWaitJobs, get: handleGetJob, list: handleListJobs, cancel: handleCancelJob }[action];
    return handler(raw) as Promise<ToolResult>;
  }),
  tool('checks', 'Discover, preview or run checks declared by the project. Run explicit discovered script names and report whether the source stayed stable.', ChecksSchema, async raw => {
    const a = ChecksSchema.parse(raw);
    if (a.action === 'discover') return result(await discoverChecks(a.path));
    const output = await runProjectChecks(a.path, a.scripts!, a.action === 'run');
    return result(output, 'passed' in output && !output.passed);
  }),
  { definition: buildWorktreeToolDefinition(), handler: raw => handleWorktrees(raw) as Promise<ToolResult> },
  tool('gui_observe', 'Observe the desktop screen of this device (read-only). Returns frameId, screenHash, screen bounds, the foreground UIA controls with compact bounds, and the control-session overlay state (overlay.armed/visible); hybrid/tree prefer the accessibility tree and fall back to a compressed screenshot. Pass sinceFrameId to learn whether the screen changed. Refreshes the 45 s control-session lease while one is armed. Enables the stale-state guard (expectedFrameId/expectedWindowId) for gui_act.', GuiObserveArgsSchema, handleGuiObserve, true),
  tool('gui_act', 'Deterministically execute a batch of GUI input actions (compact strings like C 10 20 / T "text" / K enter / S 300 / W 500, or structured objects) on this device and return the final screen state. Structured primitives: list_windows, focus_window(windowId), close_window(windowId, graceful WM_CLOSE), click_control(name[, controlType, exact, windowId, button]) and disarm. The control session stays armed (visible AI control bar/cursor + Esc×2 / mouse-move guard, reported as overlay.armed/visible) for a 45 s idle lease refreshed by every gui_act/gui_observe; pass keepArmed:false or a disarm action to end it. No local VLM is used. Actions run in order with a repeat-loop guardrail (GUI_REPEAT_LOOP) and screen-bounds checks; stopOnError (default true) stops at the first failure. Pass expectedFrameId/expectedWindowId from gui_observe to reject a stale screen before the batch starts. Sensitive actions (system shortcuts such as Win+E/Alt+Tab/Alt+F4, password-like input, destructive commands or control labels) are rejected unless the owner allowed them.', GuiActArgsSchema, handleGuiAct),
  tool('gui_run', 'Autonomous GUI loop (separate mode from gui_act): observe the screen, ask the configured planner/VLM for the next actions, execute them, and repeat until the goal is done or a limit is hit. REQUIRES explicit maxSteps (1-50) and timeoutMs (1000-300000) limits. Escalates on planner escalation (default stub reports that no planner is configured), repeat loops and rejected sensitive actions. Requires the agent guiControl.run switch. Prefer gui_observe/gui_act when you already know the actions.', GuiRunArgsSchema, handleGuiRun),
];
