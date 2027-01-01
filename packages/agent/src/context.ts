/** Each async tool chain has its own client identity, deadline and cancellation signal. */
import { AsyncLocalStorage } from 'node:async_hooks';
export interface CallPrivacyGuard {
  /**
   * Classify one UIA control label through the local PII pipeline (deterministic + model).
   * Resolves true when the label contains PII (its screen rectangle must be boxed), false when
   * it is safe to leave visible, or null when protection is unavailable (callers fail closed).
   */
  analyzeControl(name: string, controlType: string): Promise<boolean | null>;
}

export interface CallContext { id: string; client: { name?: string; version?: string } | null; remote: boolean; signal?: AbortSignal; deadline?: number; depth?: number; writePrecondition?: { path: string; sha256: string }; /** Present only while Privacy Mode protects this call's result. */ privacy?: CallPrivacyGuard }
const calls = new AsyncLocalStorage<CallContext>();
export let currentClient = { name: 'brc-agent', version: '0.0.0' };
export function setCurrentClient(info: { name?: string; version?: string }): void { currentClient = { name: info.name ?? 'unknown', version: info.version ?? 'unknown' }; }
export function withCallContext<T>(context: CallContext, fn: () => T): T { return calls.run(context, fn); }
export function getCallContext(): CallContext | undefined { return calls.getStore(); }
export function getCurrentRemoteClient() { return calls.getStore()?.client ?? null; }
export function isRemoteCall(): boolean { return calls.getStore()?.remote ?? false; }
export function checkCancelled(): void { calls.getStore()?.signal?.throwIfAborted(); }
export function getCallPrivacyGuard(): CallPrivacyGuard | undefined { return calls.getStore()?.privacy; }
