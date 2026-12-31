/**
 * Focused password-field guard (Phase 1: real UIA `IsPassword` probe).
 *
 * When the driver can report that the focused element is a password field, typing (text or key
 * presses) is rejected before any keystroke is sent unless the owner allowed sensitive input.
 * The keyword classifier in `scanGuiSensitivity` remains the primary, driver-independent guard;
 * this adds a real field check on Windows. A failing/missing probe never blocks (and never grants
 * anything beyond the existing keyword policy).
 */
import type { GuiAction } from '../gui-actions.js';
import type { GuiBackend } from './types.js';

export function actionsSendKeystrokes(actions: GuiAction[]): boolean {
  return actions.some((action) => action.type === 'type' || action.type === 'key');
}

export interface PasswordFieldGuardResult {
  blocked: boolean;
  reason?: string;
}

export async function checkPasswordFieldTyping(
  backend: Pick<GuiBackend, 'probe'>,
  actions: GuiAction[],
  allowSensitive: boolean,
): Promise<PasswordFieldGuardResult> {
  if (allowSensitive || !actionsSendKeystrokes(actions) || typeof backend.probe !== 'function') return { blocked: false };
  let isPassword = false;
  try {
    const probe = await backend.probe();
    isPassword = probe.isPassword === true;
  } catch {
    return { blocked: false };
  }
  if (!isPassword) return { blocked: false };
  return {
    blocked: true,
    reason: 'A password field is focused on the desktop (UIA IsPassword); typing is blocked unless the owner allowed sensitive GUI actions (guiControl.allowSensitive).',
  };
}
