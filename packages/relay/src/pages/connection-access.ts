/** Shared renderer for the user-facing OAuth connection access policy controls (BRC and ARC). */
import { esc } from './html.js';

export type ConnectionAccessMode = 'read' | 'full';
export type ConnectionAccessDevice = { id: string; name: string };
export type ConnectionAccessPolicy = { mode: ConnectionAccessMode; deviceIds: string[] | null };
export type ConnectionAccessState = 'editable' | 'disabled' | 'revoked' | 'shared' | 'unsupported';

export interface ConnectionAccessView {
  clientId: string;
  resource: string;
  state: ConnectionAccessState;
  policy: ConnectionAccessPolicy | null;
  devices: ConnectionAccessDevice[];
  legacy: boolean;
}

export interface ConnectionAccessOptions {
  action: string;
  csrf: string;
  views: ReadonlyMap<string, ConnectionAccessView>;
  notice?: string;
}

export const CONNECTION_ACCESS_SAVED = '접근 권한을 저장했습니다.';
export const CONNECTION_ACCESS_SHARED_MESSAGE = '다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다.';
export const connectionAccessKey = (clientId: string, resource: string): string => clientId + '\u0000' + resource;

const hidden = (name: string, value: string) => '<input type="hidden" name="' + esc(name) + '" value="' + esc(value) + '">';

export function connectionAccessCell(action: string, csrf: string, view: ConnectionAccessView | undefined): string {
  if (!view) return '—';
  if (view.state === 'disabled') return '<span class="muted">비활성화</span>';
  if (view.state === 'revoked') return '<span class="muted">연결 해제</span>';
  if (view.state === 'shared') return '<span class="muted">' + esc(CONNECTION_ACCESS_SHARED_MESSAGE) + '</span>';
  if (view.state === 'unsupported') return '<span class="muted">—</span>';
  const policy = view.policy ?? { mode: 'full' as const, deviceIds: null };
  const deviceList = view.devices.length
    ? '<div class="row access-selection"><button class="secondary" type="button" data-device-selection="all">전체 선택</button><button class="secondary" type="button" data-device-selection="none">전체 해제</button></div><div class="access-device-list">' + view.devices.map((d) => '<label><input type="checkbox" name="device_ids" value="' + esc(d.id) + '"' + (policy.deviceIds === null || policy.deviceIds.includes(d.id) ? ' checked' : '') + '> ' + esc(d.name) + '</label>').join('') + '</div>'
    : '<p class="muted">등록된 기기가 없습니다.</p>';
  const legacy = view.legacy ? '<p class="muted">기존 설정이 없는 클라이언트입니다. 저장하면 선택한 기기만 허용되며 새 기기는 자동으로 추가되지 않습니다.</p>' : '';
  const options = ([['full', '전체 접근'], ['read', '읽기 전용']] as const).map(([value, label]) => '<option value="' + value + '"' + (policy.mode === value ? ' selected' : '') + '>' + label + '</option>').join('');
  return '<form method="post" action="' + esc(action) + '" class="client-access-grid connection-access-form">' + hidden('csrf', csrf) + hidden('client_id', view.clientId) +
    '<label>접근 수준 <select name="mode" aria-label="접근 수준">' + options + '</select></label>' + deviceList + legacy +
    '<div class="row"><button class="primary" type="submit">저장</button></div></form>';
}

export function connectionAccessNotice(notice?: string): string {
  return notice ? '<p role="status">' + esc(notice) + '</p>' : '';
}
