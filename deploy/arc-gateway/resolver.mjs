import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isIPv4 } from 'node:net';

// Registry is administrator-managed and mounted read-only.
export function createRegistryResolver(directory) {
  return userId => {
    const routes = JSON.parse(readFileSync(join(directory, 'routes.json'), 'utf8'));
    if (!Array.isArray(routes) || routes.length > 4096) throw new Error('invalid registry');
    const owners = new Set(), endpoints = new Set(), secrets = new Set();
    let match;
    for (const route of routes) {
      if (!route || typeof route.userId !== 'string' || !route.userId ||
          typeof route.host !== 'string' || !isIPv4(route.host) ||
          !Number.isInteger(route.port) || route.port < 1 || route.port > 65535 ||
          typeof route.tokenFile !== 'string' || !/^[A-Za-z0-9_-]{1,80}\.token$/.test(route.tokenFile)) throw new Error('invalid route');
      const octets = route.host.split('.').map(Number);
      if (octets[0] !== 100 || octets[1] < 64 || octets[1] > 127) throw new Error('non-Tailscale route');
      const endpoint = route.host + ':' + route.port;
      if (owners.has(route.userId) || endpoints.has(endpoint) || secrets.has(route.tokenFile)) throw new Error('ambiguous route');
      owners.add(route.userId); endpoints.add(endpoint); secrets.add(route.tokenFile);
      if (route.userId === userId) match = route;
    }
    if (!match) return null;
    const token = readFileSync(join(directory, match.tokenFile), 'utf8').trim();
    if (!token || token.length > 1024 || /[\r\n]/.test(token)) throw new Error('invalid backend credential');
    return {host:match.host, port:match.port, token};
  };
}
