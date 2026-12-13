/** Service-neutral validation of an OAuth access-token record. Resource is exact. */
export interface AccessRecord {
  user_id: unknown; client_id: unknown; resource: unknown;
  scopes: unknown; expires_at: unknown; revoked: unknown;
}
export function validateOAuthAccess(row: AccessRecord | undefined | null, audience: string, now = Date.now()) {
  if (!row || row.revoked !== 0 || row.resource !== audience ||
      typeof row.expires_at !== 'number' || !Number.isSafeInteger(row.expires_at) || row.expires_at <= now ||
      typeof row.user_id !== 'string' || !row.user_id || typeof row.client_id !== 'string' || !row.client_id ||
      typeof row.scopes !== 'string') return null;
  return {userId:row.user_id,clientId:row.client_id,scopes:row.scopes.split(/\s+/).filter(Boolean),expiresAt:row.expires_at};
}
