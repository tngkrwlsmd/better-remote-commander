import { AsyncLocalStorage } from 'node:async_hooks';
export type Workspace = { username:string; operator:boolean; console:boolean; path:string; publicOrigin:string; privateOrigin:string };
export const workspace = new AsyncLocalStorage<Workspace>();
