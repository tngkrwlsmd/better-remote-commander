/**
 * MCP server factory: one low-level Server per HTTP request (stateless Streamable HTTP).
 * Tools = list_devices plus the core tools reported by the user's online agents,
 * each augmented with an optional `deviceId` argument. Invocation goes through invoke.ts.
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { CORE_AGENT_TOOL_NAMES, REMOTE_PLUGIN_TOOL_NAMES, isRemotePluginTool } from 'brc-shared';
import type { DeviceHub } from '../device-hub.js';
import type { SqliteStore } from '../store/sqlite.js';
import { invokeTool, listUserDevices, type InvokeContext } from './invoke.js';
import { checkGuiInvocation } from './gui-access.js';
import type { McpTrafficEstimator } from '../features/mcp-estimates.js';

export type McpContext = InvokeContext;
export interface McpFeatures { estimator?: McpTrafficEstimator; modelHint?: string; allowedDeviceIds?: readonly string[] | null }

export const DEVICE_ID_PROP = {
  deviceId: { type: 'string', description: 'Target device id (from list_devices). Required when more than one device is online; may be omitted when only one device is connected.' },
};

export function withDeviceId(schema: unknown): Record<string, unknown> {
  const s = (schema && typeof schema === 'object' ? { ...(schema as Record<string, unknown>) } : {}) as Record<string, unknown>;
  delete s.$schema;
  s.type = 'object';
  s.properties = { ...((s.properties as Record<string, unknown>) ?? {}), ...DEVICE_ID_PROP };
  return s;
}

const AGENT_TOOL_NAMES = new Set<string>([...CORE_AGENT_TOOL_NAMES, ...REMOTE_PLUGIN_TOOL_NAMES]);
// gui_observe is read-only and available to `read` connections; gui_act / gui_run need `full`.
const READ_ONLY_TOOLS = new Set(['list_devices', 'project_context', 'read_files', 'gui_observe']);
const READ_ONLY_ACTIONS = new Map<string, readonly string[]>([
  ['search', ['text', 'files', 'symbols']],
  ['git', ['status', 'diff', 'log']],
  ['checks', ['discover', 'preview']],
  ['worktrees', ['list']],
]);

export function readOnlyToolListed(name: string): boolean {
  return READ_ONLY_TOOLS.has(name) || READ_ONLY_ACTIONS.has(name);
}

export function readOnlyToolAllowed(name: string, args?: unknown): boolean {
  if (args !== undefined && (!args || typeof args !== 'object' || Array.isArray(args))) return false;
  const { action, isUrl } = (args ?? {}) as { action?: unknown; isUrl?: unknown };
  if (isUrl) return false;
  if (READ_ONLY_TOOLS.has(name)) return true;
  return typeof action === 'string' && (READ_ONLY_ACTIONS.get(name)?.includes(action) ?? false);
}

export const LIST_DEVICES_TOOL = {
  name: 'list_devices',
  description: 'List devices paired to this relay, with online state and ids. Call this first when more than one device may be connected.',
  inputSchema: { type: 'object', properties: {} },
  annotations: { title: 'List devices', readOnlyHint: true },
};

/** Core and explicitly opted-in gateway tools on online, non-paused devices. */
export function liveTools(hub: DeviceHub, store: SqliteStore, userId?: string, allowedDeviceIds?: readonly string[] | null) {
  const online = hub.list(userId).filter((device) => !store.getDevice(device.deviceId)?.paused && (allowedDeviceIds == null || allowedDeviceIds.includes(device.deviceId)));
  const merged = new Map<string, { name: string; description: string; inputSchema: unknown; annotations?: Record<string, unknown> }>();
  for (const device of online) {
    for (const tool of hub.get(device.deviceId)?.tools ?? []) {
      if (isRemotePluginTool(tool.name) && tool.annotations?.brcRemotePluginOptIn !== true) continue;
      if (AGENT_TOOL_NAMES.has(tool.name) && !merged.has(tool.name)) {
        merged.set(tool.name, { ...tool, inputSchema: withDeviceId(tool.inputSchema) });
      }
    }
  }
  return { online: online.length, tools: [...merged.values()] };
}

export function createMcpServer(
  hub: DeviceHub, store: SqliteStore, ctx: McpContext, relayVersion: string,
  access: 'read' | 'full' = 'full', features: McpFeatures = {},
): Server {
  const server = new Server({ name: 'brc', version: relayVersion }, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const { online: scopedOnline, tools } = liveTools(hub, store, ctx.userId, features.allowedDeviceIds);
    const visible = access === 'full' ? tools : tools.filter((tool) => readOnlyToolListed(tool.name)).map((tool) => {
      const actions = READ_ONLY_ACTIONS.get(tool.name);
      return {
        ...tool,
        description: actions ? tool.description + ' Read-only actions: ' + actions.join(', ') + '.' : tool.description,
        annotations: { ...tool.annotations, readOnlyHint: true, destructiveHint: false },
      };
    });
    const note = access === 'read' ? ' This connection only allows read-only operations.' : '';
    return { tools: [{ ...LIST_DEVICES_TOOL, description: LIST_DEVICES_TOOL.description + ' ' + scopedOnline + ' device(s) currently online.' + note }, ...visible] };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
    const { name, arguments: args } = req.params;
    if (name !== 'list_devices' && !AGENT_TOOL_NAMES.has(name)) {
      return { content: [{ type: 'text', text: 'UNKNOWN_TOOL: ' + name }], isError: true };
    }
    if (access === 'read' && !readOnlyToolAllowed(name, args)) {
      store.audit({ts:Date.now(),user_id:ctx.userId,device_id:null,client:ctx.clientId,tool:name,args_hash:null,ok:0,ms:0,error:'READ_ONLY_CONNECTION'});
      return { content: [{ type: 'text', text: 'READ_ONLY_CONNECTION: ' + name + ' does not allow this operation on a read-only connection.' }], isError: true };
    }
    if (name === 'list_devices') {
      return { content: [{ type: 'text', text: JSON.stringify({ devices: listUserDevices(hub, store, ctx.userId).filter(d => features.allowedDeviceIds == null || features.allowedDeviceIds.includes(d.deviceId)) }, null, 2) }] };
    }
    const guiCheck = checkGuiInvocation(name, access, args);
    if (!guiCheck.ok) {
      store.audit({ ts: Date.now(), user_id: ctx.userId, device_id: null, client: ctx.clientId, tool: name, args_hash: null, ok: 0, ms: 0, error: guiCheck.code });
      return { content: [{ type: 'text', text: `${guiCheck.code}: ${guiCheck.message}` }], isError: true };
    }
    const scopedArgs = { ...(args ?? {}) };
    if (features.allowedDeviceIds != null) {
      const permitted = listUserDevices(hub,store,ctx.userId).filter(d => features.allowedDeviceIds!.includes(d.deviceId) && d.online && !d.paused);
      const id = typeof scopedArgs.deviceId === 'string' && scopedArgs.deviceId ? scopedArgs.deviceId : permitted.length===1 ? permitted[0].deviceId : undefined;
      if (!id || !features.allowedDeviceIds.includes(id)) {
        store.audit({ts:Date.now(),user_id:ctx.userId,device_id:null,client:ctx.clientId,tool:name,args_hash:null,ok:0,ms:0,error:'DEVICE_SCOPE_DENIED'});
        return {content:[{type:'text',text:'DEVICE_SCOPE_DENIED: Select an allowed device using list_devices.'}],isError:true};
      }
      scopedArgs.deviceId=id;
    }
    const out = await invokeTool(hub, store, ctx, name, scopedArgs, { signal: extra.signal, modelHint: features.modelHint });
    if (!out.ok) return { content: [{ type: 'text', text: out.message }], isError: true };
    features.estimator?.track(ctx.userId, name, args, out.result, features.modelHint);
    // structuredContent carries machine-readable error codes / continuation hints from the agent.
    return { content: out.result.content, isError: out.result.isError ?? false,
      ...(out.result.structuredContent ? { structuredContent: out.result.structuredContent } : {}),
      _meta: { ...out.result._meta, deviceId: out.deviceId, deviceName: out.deviceName } } as never;
  });

  return server;
}
