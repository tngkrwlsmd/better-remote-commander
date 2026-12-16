export const PRIVACY_MODEL_BYTES = 21_503_599;
export const PRIVACY_ACTIONS = ['download','remove','enable','disable'] as const;
export type PrivacyAction = typeof PRIVACY_ACTIONS[number];
export interface PrivacyStatus {
  enabled: boolean;
  installed: boolean;
  busy: PrivacyAction | null;
  progress: number;
  error: boolean;
}
export function parsePrivacyStatus(value: unknown): PrivacyStatus | undefined {
  if (!value || typeof value !== 'object') return;
  const s = value as Record<string, unknown>;
  if (typeof s.enabled !== 'boolean' || typeof s.installed !== 'boolean' ||
      typeof s.error !== 'boolean' || typeof s.progress !== 'number' || !Number.isFinite(s.progress) ||
      s.progress < 0 || s.progress > 100 ||
      (s.busy !== null && !PRIVACY_ACTIONS.includes(s.busy as PrivacyAction))) return;
  return { enabled:s.enabled, installed:s.installed, busy:s.busy as PrivacyAction|null, progress:Math.floor(s.progress), error:s.error };
}
export function canPrivacyAction(s: PrivacyStatus, action: PrivacyAction): boolean {
  if(s.busy) return false;
  switch(action) {
    case 'download': return !s.installed && !s.enabled;
    case 'enable': return s.installed && !s.enabled;
    case 'disable': return s.enabled;
    case 'remove': return s.installed || s.error;
  }
}
