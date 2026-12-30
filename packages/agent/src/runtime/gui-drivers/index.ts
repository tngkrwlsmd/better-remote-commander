/**
 * GUI driver registry. Keeps the active driver instance for this agent process and lets
 * tests (or a future native driver plugin) replace it without touching tool code.
 */
import { ComputerUseDriver } from './computer-use-driver.js';
import { resetGuiRunner } from '../gui-runner.js';
import type { GuiBackend } from './types.js';

export * from './types.js';
export { ComputerUseDriver, COMPUTER_USE_DRIVER_ID, normalizeKeyCombo } from './computer-use-driver.js';
export {
  fitFrameToBudget, frameBudgetBytes, base64Bytes, GUI_FRAME_BUDGET_BYTES,
  cropRoiFrame, computeDirtyRects, validateRoi,
} from './gui-image.js';

let current: GuiBackend | undefined;
let resolved = false;

export function createDefaultGuiBackend(): GuiBackend {
  return new ComputerUseDriver();
}

/** The active GUI driver (created lazily, one per agent process). */
export function guiBackend(): GuiBackend {
  if (!current) { current = createDefaultGuiBackend(); resolved = true; }
  return current;
}

/** Replace the active driver (tests, or a native driver registered by the owner). null restores the default. */
export function setGuiBackend(backend: GuiBackend | null): void {
  current = backend ?? undefined;
  resolved = backend !== null;
  resetGuiRunner();
}

export function hasResolvedGuiBackend(): boolean {
  return resolved;
}
