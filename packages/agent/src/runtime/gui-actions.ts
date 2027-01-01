/** Structured GUI action schema shared by gui_act, gui_run and the compact action parser. */
import { z } from 'zod';
import { GUI_LIMITS } from 'brc-shared';

const Coord = z.number().int().min(0).max(100_000);
const Sensitive = z.boolean().optional().describe(
  'Set true when the action targets a password/secret field or a destructive control. ' +
  'The Relay raises the risk level and the Agent rejects it unless the owner allowed sensitive GUI actions.',
);

export const GuiActionSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('click'), x: Coord, y: Coord, button: z.enum(['left', 'right', 'middle']).default('left'), sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('double_click'), x: Coord, y: Coord, sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('move'), x: Coord, y: Coord, sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('drag'), fromX: Coord, fromY: Coord, toX: Coord, toY: Coord, sensitive: Sensitive }).strict(),
  z.object({
    type: z.literal('scroll'),
    direction: z.enum(['up', 'down', 'left', 'right']),
    amount: z.number().int().min(1).max(10_000).default(300),
    x: Coord.optional(), y: Coord.optional(), sensitive: Sensitive,
  }).strict(),
  z.object({ type: z.literal('type'), text: z.string().min(1).max(GUI_LIMITS.maxTextLength), sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('key'), keys: z.string().min(1).max(120).regex(/^[\x21-\x7E]+$/, 'Use printable key names joined by + (e.g. ctrl+c).'), sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('wait'), ms: z.number().int().min(0).max(30_000), sensitive: Sensitive }).strict(),
  // Safe multi-app window/control primitives (P0-3): explicit alternatives to blocked system
  // shortcuts (Win+E / Alt+Tab / Alt+F4 stay rejected) and foreground-only observation.
  z.object({ type: z.literal('list_windows'), sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('focus_window'), windowId: z.string().regex(/^\d{1,20}$/, 'Use a decimal windowId from list_windows.'), sensitive: Sensitive }).strict(),
  z.object({ type: z.literal('close_window'), windowId: z.string().regex(/^\d{1,20}$/, 'Use a decimal windowId from list_windows.'), sensitive: Sensitive }).strict(),
  z.object({
    type: z.literal('click_control'),
    name: z.string().min(1).max(256),
    controlType: z.string().min(1).max(40).optional(),
    exact: z.boolean().default(false),
    windowId: z.string().regex(/^\d{1,20}$/).optional(),
    button: z.enum(['left', 'right', 'middle']).default('left'),
    sensitive: Sensitive,
  }).strict(),
  z.object({ type: z.literal('disarm'), sensitive: Sensitive }).strict(),
]);

export type GuiAction = z.infer<typeof GuiActionSchema>;

/** Stable key for repeat-loop detection: the same action on the same screen hashes equal. */
export function guiActionKey(action: GuiAction): string {
  const record = action as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) if (record[key] !== undefined) sorted[key] = record[key];
  return JSON.stringify(sorted);
}

export interface GuiScreenSize { width: number; height: number }

/** Point actions must stay inside the known screen bounds; returns a reason when out of bounds. */
export function guiActionOutOfBounds(action: GuiAction, screen?: GuiScreenSize): string | undefined {
  if (!screen || !(screen.width > 0) || !(screen.height > 0)) return undefined;
  const points: Array<[string, number, number]> = [];
  if (action.type === 'click' || action.type === 'double_click' || action.type === 'move') points.push(['point', action.x, action.y]);
  else if (action.type === 'drag') {
    points.push(['from', action.fromX, action.fromY]);
    points.push(['to', action.toX, action.toY]);
  } else if (action.type === 'scroll') {
    if (action.x !== undefined && action.y !== undefined) points.push(['scroll point', action.x, action.y]);
  }
  for (const [label, x, y] of points) {
    if (x >= screen.width || y >= screen.height) return `${action.type} ${label} (${x}, ${y}) is outside the screen bounds ${screen.width}x${screen.height}.`;
  }
  return undefined;
}
