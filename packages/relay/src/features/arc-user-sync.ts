import type { DatabaseSync } from 'node:sqlite';
import type { UserRow } from '../store/sqlite.js';

/**
 * One-way account provisioning: a BRC invitation signup is recorded in a small
 * outbox in the BRC database and pulled by ARC over the existing private Unix
 * authorization socket. Only the user identity and password verifier cross the
 * boundary; ARC sessions, OAuth grants/tokens, MFA records and BRC devices are
 * never copied or shared.
 */
export type ArcUserSyncRecord = { id: string; username: string; password_hash: string; created_at: number };
export type ArcUserSyncResult = 'synced' | 'conflict' | 'rejected';
export type ArcUserSyncOutbox = {
  pending(): ArcUserSyncRecord[];
  ack(userId: string, result: string): boolean;
};
export type ArcUserSyncClient = (op: 'arcUsersPending' | 'arcUserAck', ...args: string[]) => Promise<unknown>;

const USER_ID = /^[A-Za-z0-9_-]{8,128}$/;
const USERNAME = /^[a-z0-9_.-]{3,64}$/;
const PASSWORD_HASH = /^[0-9a-f]{32}:[0-9a-f]{128}$/;
const RESULTS = ['synced', 'conflict', 'rejected'] as const;

export function createArcUserSyncSchema(db: DatabaseSync): void {
  db.exec("CREATE TABLE IF NOT EXISTS arc_user_sync_outbox(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,username TEXT NOT NULL,password_hash TEXT NOT NULL,created_at INTEGER NOT NULL,queued_at INTEGER NOT NULL,result TEXT,acked_at INTEGER) STRICT");
}

/** Called inside the BRC signup transaction so account creation and queued sync commit together. */
export function enqueueArcUserSync(db: DatabaseSync, user: UserRow, now = Date.now()): void {
  createArcUserSyncSchema(db);
  db.prepare('INSERT OR IGNORE INTO arc_user_sync_outbox(user_id,username,password_hash,created_at,queued_at) VALUES(?,?,?,?,?)')
    .run(user.id, user.username, user.password_hash, user.created_at, now);
}

/** Server side of the BRC private socket: expose only unacknowledged signup records. */
export function createArcUserSyncOutbox(db: DatabaseSync, limit = 50): ArcUserSyncOutbox {
  createArcUserSyncSchema(db);
  return {
    pending() {
      return db.prepare('SELECT user_id AS id,username,password_hash,created_at FROM arc_user_sync_outbox WHERE acked_at IS NULL ORDER BY queued_at ASC, user_id ASC LIMIT ?').all(limit) as unknown as ArcUserSyncRecord[];
    },
    ack(userId, result) {
      if (typeof userId !== 'string' || !USER_ID.test(userId) || !(RESULTS as readonly string[]).includes(result)) return false;
      return Number(db.prepare('UPDATE arc_user_sync_outbox SET result=?,acked_at=? WHERE user_id=? AND acked_at IS NULL').run(result, Date.now(), userId).changes) === 1;
    },
  };
}

/** ARC side: idempotent, conflict-preserving application of one provisioned account. */
export function applyArcUserSync(db: DatabaseSync, raw: unknown): ArcUserSyncResult {
  if (!raw || typeof raw !== 'object') return 'rejected';
  const r = raw as Partial<ArcUserSyncRecord>;
  const createdAt = Number(r.created_at);
  if (typeof r.id !== 'string' || !USER_ID.test(r.id) || typeof r.username !== 'string' || !USERNAME.test(r.username) || typeof r.password_hash !== 'string' || !PASSWORD_HASH.test(r.password_hash) || !Number.isSafeInteger(createdAt) || createdAt <= 0) return 'rejected';
  const existing = db.prepare('SELECT id,username,password_hash,created_at FROM users WHERE id=?').get(r.id) as ArcUserSyncRecord | undefined;
  if (existing) return existing.username === r.username && existing.password_hash === r.password_hash && Number(existing.created_at) === createdAt ? 'synced' : 'conflict';
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(r.username)) return 'conflict';
  try {
    db.prepare('INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)').run(r.id, r.username, r.password_hash, createdAt);
    return 'synced';
  } catch {
    const again = db.prepare('SELECT id,username,password_hash,created_at FROM users WHERE id=?').get(r.id) as ArcUserSyncRecord | undefined;
    return again && again.username === r.username && again.password_hash === r.password_hash && Number(again.created_at) === createdAt ? 'synced' : 'conflict';
  }
}

export function startArcUserSync(db: DatabaseSync, client: ArcUserSyncClient, options: { intervalMs?: number; onError?: (error: unknown) => void } = {}) {
  const requested = Number(options.intervalMs);
  const interval = Math.max(250, Math.min(Number.isFinite(requested) ? requested : 2000, 60_000));
  let stopped = false, busy = false, timer: ReturnType<typeof setInterval> | undefined;
  async function runOnce(): Promise<void> {
    if (busy || stopped) return;
    busy = true;
    try {
      const pending = await client('arcUsersPending');
      if (!Array.isArray(pending)) return;
      for (const raw of pending.slice(0, 100)) {
        const result = applyArcUserSync(db, raw);
        const candidate = raw && typeof raw === 'object' ? (raw as { id?: unknown }).id : undefined;
        const id = typeof candidate === 'string' && USER_ID.test(candidate) ? candidate : '';
        if (id) await client('arcUserAck', id, result);
      }
    } catch (error) {
      options.onError?.(error);
    } finally {
      busy = false;
    }
  }
  timer = setInterval(() => { void runOnce(); }, interval);
  timer.unref?.();
  const ready = runOnce();
  return {
    ready,
    runOnce,
    stop() { stopped = true; if (timer) clearInterval(timer); timer = undefined; },
  };
}
