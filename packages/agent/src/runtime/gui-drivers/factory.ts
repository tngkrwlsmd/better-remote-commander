/**
 * GUI backend factory contract.
 *
 * Resolution order:
 *   1. BRC_GUI_BACKEND=<id>:
 *        computer-use-mcp / computer-use -> compatibility driver (computer-use-mcp plugin)
 *        <registered native provider id>  -> that native driver
 *        windows-uia / macos-ax / linux-atspi (not implemented here) -> contract-only backend
 *        unknown value                    -> compatibility driver (safe default)
 *   2. BRC_GUI_BACKEND unset or "auto" -> the first available registered native provider for this
 *      platform (on win32: `windows-native` when the bundled helper binary exists), otherwise
 *      the computer-use-mcp compatibility driver.
 * No native module is loaded at import time, so headless Linux and CI builds stay portable.
 */
import { ComputerUseDriver, type ComputerUseDriverOptions } from './computer-use-driver.js';
import { ContractOnlyGuiBackend, NATIVE_GUI_CONTRACTS, nativeGuiContract, type GuiNativeBackendProvider } from './native-contracts.js';
import type { GuiBackend } from './types.js';

const registered = new Map<string, GuiNativeBackendProvider>();

export function registerNativeGuiBackend(provider: GuiNativeBackendProvider): void {
  registered.set(provider.id, provider);
}

export function unregisterNativeGuiBackend(id: string): void {
  registered.delete(id);
}

export interface ResolveGuiBackendOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  providers?: Map<string, GuiNativeBackendProvider>;
  computerUse?: ComputerUseDriverOptions;
}

export function resolveGuiBackend(options: ResolveGuiBackendOptions = {}): GuiBackend {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const providers = options.providers ?? registered;
  const requested = (env.BRC_GUI_BACKEND ?? '').trim().toLowerCase();
  const compatibility = () => new ComputerUseDriver(options.computerUse ?? { platform, env });

  if (requested && requested !== 'auto') {
    if (requested === 'computer-use-mcp' || requested === 'computer-use') return compatibility();
    const provider = providers.get(requested);
    if (provider) return provider.create(env);
    const contract = nativeGuiContract(requested);
    if (contract) return new ContractOnlyGuiBackend(contract);
    return compatibility();
  }
  const native = [...providers.values()].find((provider) => provider.platform === platform && (provider.isAvailable ? provider.isAvailable(env) : true));
  if (native) return native.create(env);
  return compatibility();
}

export { NATIVE_GUI_CONTRACTS };
