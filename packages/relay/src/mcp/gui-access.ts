/**
 * Relay-side GUI invocation enforcement (boundary, not observation).
 *
 * - Connection scope: `read` may call gui_observe only; gui_act / gui_run need `full`.
 * - gui_run must carry bounded maxSteps and timeoutMs limits before it is dispatched.
 * The Agent re-validates the same rules with its own config policy.
 */
import { GUI_LIMITS, guiAccessForTool, guiRunLimitsValid, isGuiTool } from 'brc-shared';

export type GuiCheck = { ok: true } | { ok: false; code: string; message: string };

export function checkGuiInvocation(tool: string, access: 'read' | 'full', args: unknown): GuiCheck {
  if (!isGuiTool(tool)) return { ok: true };
  const scope = guiAccessForTool(tool, access);
  if (!scope.allowed) return { ok: false, code: 'READ_ONLY_CONNECTION', message: scope.reason ?? 'Read-only connection.' };
  if (tool === 'gui_run' && !guiRunLimitsValid(args)) {
    return {
      ok: false,
      code: 'GUI_LIMIT_REQUIRED',
      message: `gui_run requires maxSteps (1-${GUI_LIMITS.maxSteps}) and timeoutMs (${GUI_LIMITS.minTimeoutMs}-${GUI_LIMITS.maxTimeoutMs}); the request was not dispatched.`,
    };
  }
  return { ok: true };
}
