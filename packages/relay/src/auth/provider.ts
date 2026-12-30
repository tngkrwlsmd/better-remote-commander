/**
 * Better Remote Commander (BRC) OAuth 2.0 provider for @modelcontextprotocol/sdk's mcpAuthRouter.
 * Authorization code + PKCE (S256), dynamic client registration, refresh tokens, revocation.
 * User login is a cookie session set by /auth/login (see sessions.ts); authorize() renders consent.
 */
import type { Response } from 'express';
import type { OAuthServerProvider, AuthorizationParams } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { OAuthRegisteredClientsStore } from '@modelcontextprotocol/sdk/server/auth/clients.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { OAuthClientInformationFull, OAuthTokens, OAuthTokenRevocationRequest } from '@modelcontextprotocol/sdk/shared/auth.js';
import { InvalidGrantError, InvalidRequestError, InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { SqliteStore, randomToken, sha256, type TokenRow } from '../store/sqlite.js';
import { validateOAuthAccess } from 'brc-shared/oauth-access';

export const SCOPES = ['mcp:tools'];
const AUTH_CODE_TTL_MS = 10 * 60_000;
const ACCESS_TTL_MS = 60 * 60_000;
const REFRESH_TTL_MS = 30 * 86_400_000;
export const PENDING_CLIENT_TTL_MS = 30 * 60_000;
export const MAX_PENDING_CLIENTS = 400;
const PENDING_SWEEP_INTERVAL_MS = 60_000;

/** A dynamically registered OAuth client kept in memory until the first token exchange succeeds. */
export interface PendingClientRow { client_id: string; client_secret: string | null; metadata: string; created_at: number; expires_at: number }
export interface RelayClientsStoreOptions { ttlMs?: number; max?: number; now?: () => number }

export class RelayClientsStore implements OAuthRegisteredClientsStore {
  private readonly pending = new Map<string, PendingClientRow>();
  private readonly ttlMs: number;
  private readonly max: number;
  private readonly now: () => number;

  constructor(private readonly store: SqliteStore, options: RelayClientsStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? PENDING_CLIENT_TTL_MS;
    this.max = options.max ?? MAX_PENDING_CLIENTS;
    this.now = options.now ?? Date.now;
    setInterval(() => this.sweep(), PENDING_SWEEP_INTERVAL_MS).unref();
  }

  /** Remove expired in-memory registrations. Also called lazily from reads and registrations. */
  sweep(): void {
    const cutoff = this.now();
    for (const [clientId, row] of this.pending) if (row.expires_at <= cutoff) this.pending.delete(clientId);
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    const row = this.store.getClient(clientId);
    if (row) return JSON.parse(row.metadata) as OAuthClientInformationFull;
    const pending = this.pendingClient(clientId);
    return pending ? (JSON.parse(pending.metadata) as OAuthClientInformationFull) : undefined;
  }

  pendingClient(clientId: string): PendingClientRow | undefined {
    const row = this.pending.get(clientId);
    if (!row) return undefined;
    if (row.expires_at <= this.now()) { this.pending.delete(clientId); return undefined; }
    return row;
  }

  removePending(clientId: string): void { this.pending.delete(clientId); }
  pendingCount(): number { this.sweep(); return this.pending.size; }

  registerClient(client: Omit<OAuthClientInformationFull, 'client_id' | 'client_id_issued_at'>): OAuthClientInformationFull {
    const created = this.now();
    const full: OAuthClientInformationFull = {
      ...client,
      client_id: `cl_${randomToken(16)}`,
      client_id_issued_at: Math.floor(created / 1000),
    };
    if (client.token_endpoint_auth_method !== 'none') full.client_secret = randomToken(32);
    this.sweep();
    if (this.pending.size >= this.max) {
      // Map preserves insertion order: evict the oldest pending registration to bound memory.
      const oldest = this.pending.keys().next().value;
      if (oldest !== undefined) this.pending.delete(oldest);
    }
    this.pending.set(full.client_id, {
      client_id: full.client_id,
      client_secret: full.client_secret ?? null,
      metadata: JSON.stringify(full),
      created_at: created,
      expires_at: created + this.ttlMs,
    });
    return full;
  }
}

export interface ProviderDeps {
  store: SqliteStore;
  /** Resolve logged-in user id from the request cookie, or null. */
  currentUserId: (res: Response) => string | null;
  /** Render login page that returns to `returnTo` after success. */
  renderLogin: (res: Response, returnTo: string) => void;
  /** Render consent page for this exact validated request; form posts back to /auth/consent with the pending id. */
  renderConsent: (res: Response, pendingId: string, client: OAuthClientInformationFull, scopes: string[], redirectUri: string) => void;
  /** Canonical OAuth issuer. Returned in every authorization response (RFC 9207). */
  issuer: string;
  /** Exact resource served by this verifier (BRC /mcp). */
  resource?: string;
  /** Explicit resources that may receive tokens from this shared authorization server. */
  allowedResources?: string[];
  consentPath?: string;
  tokenService?: 'brc'|'arc';
  /** Test overrides for the in-memory pending client lifetime and capacity. */
  pendingClientTtlMs?: number;
  pendingClientMax?: number;
  pendingClientNow?: () => number;
  /** Report a security-relevant OAuth event (e.g. refresh token reuse). Never receives token material. */
  onSecurityEvent?: (kind: string, userId: string | null) => void;
}

/** Authorization request parked between login/consent and code issuance (in memory; short-lived). */
export interface PendingAuth { client: OAuthClientInformationFull; params: AuthorizationParams; createdAt: number }

export class RelayOAuthProvider implements OAuthServerProvider {
  readonly clientsStore: RelayClientsStore;
  readonly pending = new Map<string, PendingAuth>();
  private readonly resource: string;
  private readonly allowedResources: Set<string>;

  constructor(private readonly deps: ProviderDeps) {
    this.resource = deps.resource ?? new URL('/mcp', deps.issuer).toString();
    this.allowedResources = new Set((deps.allowedResources ?? [this.resource]).map((value) => new URL(value).toString()));
    if (!this.allowedResources.has(this.resource)) throw new Error('BRC resource must be included in allowed OAuth resources');
    this.clientsStore = new RelayClientsStore(deps.store, { ttlMs: deps.pendingClientTtlMs, max: deps.pendingClientMax, now: deps.pendingClientNow });
    setInterval(() => {
      const cutoff = Date.now() - AUTH_CODE_TTL_MS;
      for (const [k, v] of this.pending) if (v.createdAt < cutoff) this.pending.delete(k);
    }, 60_000).unref();
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    if(this.deps.store.oauthClientDisabled(client.client_id))throw new InvalidRequestError("client disabled");
    this.requireAllowedResource(params.resource);
    // The consent page must only ever display a callback registered for this client.
    if (!Array.isArray(client.redirect_uris) || !client.redirect_uris.includes(params.redirectUri)) throw new InvalidRequestError('Unregistered redirect_uri');
    const pendingId = randomToken(16);
    this.pending.set(pendingId, { client, params, createdAt: Date.now() });
    const userId = this.deps.currentUserId(res);
    if (!userId) return this.deps.renderLogin(res, `${this.deps.consentPath??'/auth/consent'}?pending=${pendingId}`);
    return this.deps.renderConsent(res, pendingId, client, params.scopes ?? SCOPES, params.redirectUri);
  }

  /** Called by the consent POST handler after the user approved. Returns the redirect URL. */
  issueCode(pendingId: string, userId: string): string {
    const p = this.pending.get(pendingId);
    if (!p || this.deps.store.oauthClientDisabled(p.client.client_id) || !this.clientsStore.getClient(p.client.client_id)) throw new InvalidRequestError('authorization request expired');
    const resource = this.requireAllowedResource(p.params.resource);
    this.pending.delete(pendingId);
    const code = randomToken(32);
    this.deps.store.insertAuthCode({
      code, client_id: p.client.client_id, user_id: userId, code_challenge: p.params.codeChallenge,
      redirect_uri: p.params.redirectUri, scopes: (p.params.scopes ?? SCOPES).join(' '),
      resource, expires_at: Date.now() + AUTH_CODE_TTL_MS,
    });
    const url = new URL(p.params.redirectUri);
    url.searchParams.set('code', code);
    if (p.params.state) url.searchParams.set('state', p.params.state);
    url.searchParams.set('iss', this.deps.issuer);
    return url.toString();
  }

  denyCode(pendingId: string): string | null {
    const p = this.pending.get(pendingId);
    if (!p) return null;
    this.pending.delete(pendingId);
    const url = new URL(p.params.redirectUri);
    url.searchParams.set('error', 'access_denied');
    if (p.params.state) url.searchParams.set('state', p.params.state);
    url.searchParams.set('iss', this.deps.issuer);
    return url.toString();
  }

  async challengeForAuthorizationCode(client: OAuthClientInformationFull, authorizationCode: string): Promise<string> {
    const row = this.deps.store.peekAuthCode(authorizationCode);
    if (!row || row.client_id !== client.client_id) throw new InvalidGrantError('invalid authorization code');
    return row.code_challenge;
  }

  async exchangeAuthorizationCode(client: OAuthClientInformationFull, authorizationCode: string, _codeVerifier?: string, redirectUri?: string, resource?: URL): Promise<OAuthTokens> {
    const row = this.deps.store.takeAuthCode(authorizationCode);
    if (!row || row.client_id !== client.client_id) throw new InvalidGrantError('invalid authorization code');
    if (redirectUri && redirectUri !== row.redirect_uri) throw new InvalidGrantError('redirect_uri mismatch');
    const requestedResource = resource?.toString() ?? null;
    if (!row.resource || !this.allowedResources.has(row.resource)) throw new InvalidGrantError('invalid resource audience');
    if (requestedResource && requestedResource !== row.resource) throw new InvalidGrantError('resource mismatch');
    if(!this.deps.store.getUser(row.user_id)||this.deps.store.oauthClientDisabled(client.client_id))throw new InvalidGrantError("connection unavailable");
    const pending=this.clientsStore.pendingClient(client.client_id);
    if(!this.deps.store.getClient(client.client_id)&&!pending)throw new InvalidGrantError('connection unavailable');
    const prepared=this.prepareTokens(client.client_id,row.user_id,row.scopes.split(' '),row.resource,randomToken(16));
    // Promote a pending DCR client in the same transaction that persists its tokens and grant.
    this.deps.store.finalizeClientAuthorization(
      pending?{client_id:pending.client_id,client_secret:pending.client_secret,metadata:pending.metadata,created_at:pending.created_at}:null,
      prepared.accessRow,prepared.refreshRow,row.user_id,client.client_id,row.resource,
    );
    if(pending)this.clientsStore.removePending(client.client_id);
    return prepared.tokens;
  }

  async exchangeRefreshToken(client: OAuthClientInformationFull, refreshToken: string, scopes?: string[], resource?: URL): Promise<OAuthTokens> {
    const store = this.deps.store;
    // Look up even revoked rows: a refresh token that was already rotated and is presented again is theft.
    const row = store.findToken(refreshToken, 'refresh');
    if (!row || row.client_id !== client.client_id) throw new InvalidGrantError('invalid refresh token');
    if (row.rotated_at !== null && row.rotated_at !== undefined) {
      this.revokeFamilyOnReuse(row);
      throw new InvalidGrantError('invalid refresh token');
    }
    if (row.revoked || (row.expires_at !== null && row.expires_at <= Date.now()) || !store.getUser(row.user_id) || store.oauthClientDisabled(client.client_id)) throw new InvalidGrantError('invalid refresh token');
    const requestedResource = resource?.toString() ?? null;
    if (!row.resource || !this.allowedResources.has(row.resource)) throw new InvalidGrantError('invalid refresh token audience');
    if (requestedResource && requestedResource !== row.resource) throw new InvalidGrantError('resource mismatch');
    const familyId = row.family_id ?? randomToken(16);
    if (!store.rotateRefreshToken(refreshToken, familyId, Date.now())) {
      // Lost a rotation race (or the token was revoked concurrently): never mint a second descendant.
      const current = store.findToken(refreshToken, 'refresh');
      if (current && current.rotated_at !== null && current.rotated_at !== undefined) this.revokeFamilyOnReuse(current);
      throw new InvalidGrantError('invalid refresh token');
    }
    const granted = row.scopes.split(' ');
    const wanted = scopes?.length ? scopes.filter((s) => granted.includes(s)) : granted;
    const tokens = this.mint(client.client_id, row.user_id, wanted, row.resource, familyId);
    store.recordOAuthRefresh(row.user_id, client.client_id, row.resource);
    return tokens;
  }

  /** Reuse of an already-rotated refresh token: revoke the whole token family and record the event. */
  private revokeFamilyOnReuse(row: TokenRow): void {
    if (row.family_id) this.deps.store.revokeTokenFamily(row.family_id);
    try { this.deps.onSecurityEvent?.('oauth_refresh_token_reuse', row.user_id); } catch { /* reporting must not hide the grant rejection */ }
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    if (token.startsWith('brc_ak_') || token.startsWith('sesrdp_ak_')) {
      const key = this.deps.store.getApiKey(token);
      if (!key) throw new InvalidTokenError('invalid or revoked API key');
      return { token, clientId: `apikey:${key.name}`, scopes: SCOPES, expiresAt: Math.floor(Date.now() / 1000) + 3600, extra: { userId: key.user_id, apiKey: key.prefix } };
    }
    const row = this.deps.store.getToken(token, 'access');
    if (!row || this.deps.store.oauthClientDisabled(row.client_id)) throw new InvalidTokenError('invalid or expired access token');
    if (row.resource !== this.resource) throw new InvalidTokenError('invalid resource audience');
    const checked = validateOAuthAccess(row, this.resource);
    if (!checked) throw new InvalidTokenError('invalid or expired access token');
    return {
      token, clientId: checked.clientId, scopes: checked.scopes,
      expiresAt: Math.floor(checked.expiresAt / 1000),
      resource: new URL(this.resource),
      extra: { userId: checked.userId },
    };
  }

  async revokeToken(client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest): Promise<void> {
    const row = this.deps.store.getToken(request.token, 'access') ?? this.deps.store.getToken(request.token, 'refresh');
    if (row && row.client_id === client.client_id) this.deps.store.revokeToken(request.token);
  }

  private requireAllowedResource(resource?: URL): string {
    const value = resource?.toString();
    if (!value || !this.allowedResources.has(value)) throw new InvalidRequestError('missing or unsupported resource audience');
    return value;
  }

  private prepareTokens(clientId: string, userId: string, scopes: string[], resource: string | null, familyId: string): { tokens: OAuthTokens; accessRow: TokenRow; refreshRow: TokenRow } {
    const service=this.deps.tokenService??'brc';
    const access = `${service}_at_${randomToken(32)}`;
    const refresh = `${service}_rt_${randomToken(32)}`;
    const now = Date.now();
    const base={client_id:clientId,user_id:userId,scopes:scopes.join(' '),resource,revoked:0,family_id:familyId,rotated_at:null};
    return {
      tokens:{access_token:access,token_type:'bearer',expires_in:ACCESS_TTL_MS/1000,refresh_token:refresh,scope:scopes.join(' ')},
      accessRow:{...base,token_hash:sha256(access),kind:'access',expires_at:now+ACCESS_TTL_MS,created_at:now},
      refreshRow:{...base,token_hash:sha256(refresh),kind:'refresh',expires_at:now+REFRESH_TTL_MS,created_at:now},
    };
  }

  private mint(clientId: string, userId: string, scopes: string[], resource: string | null, familyId: string = randomToken(16)): OAuthTokens {
    const { tokens, accessRow, refreshRow } = this.prepareTokens(clientId, userId, scopes, resource, familyId);
    this.deps.store.insertToken(accessRow);
    this.deps.store.insertToken(refreshRow);
    return tokens;
  }
}
