import type { Response } from 'express';
import type { ActivityEvent, SqliteStore } from '../store/sqlite.js';

const MAX_PER_USER = 3;
const MAX_GLOBAL = 64;
const MAX_REPLAY = 100;
const MAX_EVENT_BYTES = 1024;
const MAX_EVENTS_PER_MINUTE = 240;
const MAX_BYTES_PER_MINUTE = 128 * 1024;

interface Subscriber {
  userId: string;
  response: Response;
  authorized: () => boolean;
  heartbeat?: ReturnType<typeof setInterval>;
  windowAt: number;
  events: number;
  bytes: number;
  closed: boolean;
}

export class ActivityStreams {
  private readonly clients = new Map<string, Set<Subscriber>>();
  private total = 0;
  private readonly stopListening: () => void;

  constructor(private readonly store: SqliteStore) {
    this.stopListening = store.onActivity((event) => this.broadcast(event));
  }

  subscribe(userId: string, response: Response, afterId: number, authorized: () => boolean, watchArc = false): boolean {
    const existing = this.clients.get(userId);
    if (this.total >= MAX_GLOBAL || (existing?.size ?? 0) >= MAX_PER_USER) return false;

    response.status(200);
    response.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    response.setHeader('Cache-Control', 'no-cache, no-store, no-transform');
    response.setHeader('Connection', 'keep-alive');
    response.setHeader('X-Accel-Buffering', 'no');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.flushHeaders();

    const subscriber: Subscriber = {
      userId, response, authorized, windowAt: Date.now(), events: 0, bytes: 0, closed: false,
    };
    const set = existing ?? new Set<Subscriber>();
    set.add(subscriber);
    this.clients.set(userId,set);
    this.total++;
    response.on('close', () => this.remove(subscriber,false));

    if (!this.write(subscriber, 'retry: 3000\n: BRC activity stream\n\n')) {
      this.remove(subscriber,false,true);
      return true;
    }

    const state = this.store.activityState(userId);
    const replay = this.store.activityAfter(userId,afterId,MAX_REPLAY+1);
    if (afterId < state.prunedThrough || replay.length > MAX_REPLAY) {
      this.writeControl(subscriber,'resync',{reason:'replay_window'});
      this.remove(subscriber,true);
      return true;
    }
    for (const event of replay) if (!this.send(subscriber,event)) return true;

    let arcStamp:string|undefined;let ticks=0;
    const refreshArc=()=>{
      if(!watchArc)return true;
      const stamp=this.store.arcAuditStamp(userId);
      if(stamp===arcStamp)return true;
      arcStamp=stamp;
      return this.write(subscriber,"event: audit_refresh\ndata: {}\n\n");
    };
    if(!refreshArc()){this.remove(subscriber,false,true);return true;}
    subscriber.heartbeat = setInterval(() => {
      if (!subscriber.authorized()) {
        this.writeControl(subscriber,'auth_expired',{});
        this.remove(subscriber,true);
        return;
      }
      if (!refreshArc() || ((!watchArc||++ticks%5===0) && !this.write(subscriber,': keep-alive\n\n'))) this.remove(subscriber,false,true);
    },watchArc?5000:25_000);
    subscriber.heartbeat.unref?.();
    return true;
  }

  private broadcast(event: ActivityEvent): void {
    const set = this.clients.get(event.user_id);
    if (!set) return;
    for (const subscriber of [...set]) this.send(subscriber,event);
  }

  private send(subscriber: Subscriber,event: ActivityEvent): boolean {
    if (subscriber.closed) return false;
    if (!subscriber.authorized()) {
      this.writeControl(subscriber,'auth_expired',{});
      this.remove(subscriber,true);
      return false;
    }
    const data = JSON.stringify({kind:event.kind,...event.payload});
    const frame = 'id: '+event.id+'\nevent: activity\ndata: '+data+'\n\n';
    const bytes = Buffer.byteLength(frame);
    if (bytes > MAX_EVENT_BYTES) { this.remove(subscriber,true); return false; }
    const now = Date.now();
    if (now - subscriber.windowAt >= 60_000) { subscriber.windowAt=now; subscriber.events=0; subscriber.bytes=0; }
    if (subscriber.events+1 > MAX_EVENTS_PER_MINUTE || subscriber.bytes+bytes > MAX_BYTES_PER_MINUTE) {
      this.remove(subscriber,true);
      return false;
    }
    subscriber.events++;
    subscriber.bytes += bytes;
    if (!this.write(subscriber,frame)) { this.remove(subscriber,false,true); return false; }
    return true;
  }

  private writeControl(subscriber: Subscriber,name: string,data: object): void {
    if (!subscriber.closed) this.write(subscriber,'event: '+name+'\ndata: '+JSON.stringify(data)+'\n\n');
  }

  private write(subscriber: Subscriber,frame: string): boolean {
    if (subscriber.closed || subscriber.response.destroyed || subscriber.response.writableEnded) return false;
    return subscriber.response.write(frame);
  }

  private remove(subscriber: Subscriber,end: boolean,destroy = false): void {
    if (subscriber.closed) return;
    subscriber.closed = true;
    if (subscriber.heartbeat) clearInterval(subscriber.heartbeat);
    const set = this.clients.get(subscriber.userId);
    set?.delete(subscriber);
    if (set && set.size===0) this.clients.delete(subscriber.userId);
    this.total = Math.max(0,this.total-1);
    if (destroy && !subscriber.response.destroyed) subscriber.response.destroy();
    else if (end && !subscriber.response.writableEnded && !subscriber.response.destroyed) subscriber.response.end();
  }

  close(): void {
    this.stopListening();
    for (const set of this.clients.values()) for (const subscriber of [...set]) this.remove(subscriber,true);
  }
}
