export const CORE_AGENT_TOOL_NAMES = [
  'project_context', 'search', 'read_files', 'edit_files', 'git',
  'run_command', 'jobs', 'checks', 'worktrees',
  'gui_observe', 'gui_act', 'gui_run',
] as const;

// Optional, owner-approved gateway. Not part of the core job-step allowlist.
export const REMOTE_PLUGIN_TOOL_NAMES = ['list_plugin_tools', 'call_plugin_tool'] as const;
const remotePluginNames = new Set<string>(REMOTE_PLUGIN_TOOL_NAMES);
export function isRemotePluginTool(name: string): boolean {
  return remotePluginNames.has(name);
}
