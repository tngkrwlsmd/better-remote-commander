import { lstat, readdir, readlink, realpath, stat, symlink, unlink, readFile, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const inside = (root, path) => {
  const rel = relative(root, path);
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep);
};

const stripDevicePrefix = (value) => {
  const text = String(value);
  if (/^\\\\\?\\UNC\\/i.test(text)) return '\\\\' + text.slice(8);
  return text.replace(/^(?:\\\\\?\\|\\\?\?\\)/, '');
};

// Windows paths ignore case and may carry a \\?\ prefix or mixed slashes.
// Compare segment by segment and return the segments below root, or null.
export function windowsRelativeInside(target, root) {
  const segments = (value) => stripDevicePrefix(value).replace(/\//g, '\\').replace(/\\+$/, '').split('\\').filter(Boolean);
  const rootParts = segments(root);
  const targetParts = segments(target);
  if (rootParts.length === 0 || targetParts.length < rootParts.length) return null;
  for (let index = 0; index < rootParts.length; index += 1) {
    if (rootParts[index].toLowerCase() !== targetParts[index].toLowerCase()) return null;
  }
  return targetParts.slice(rootParts.length);
}

// Windows bsdtar can restore directory symlinks as file symlinks. Validate the
// complete link graph first, then restore directory links as local junctions.
// With previousRoot, links that still point into a renamed staging folder are
// mapped onto the same relative path inside packageDir.
// No dependency or path outside this package is touched.
export async function restoreWindowsAgentLinks(packageDir, options = {}) {
  if (process.platform !== 'win32') throw Error('Windows packages only');
  const root = await realpath(packageDir);
  const previousRoot = options.previousRoot;
  const links = [];
  async function walk(dir) {
    for (const name of await readdir(dir)) {
      const path = join(dir, name);
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const link = await readlink(path);
        const resolved = resolve(dirname(path), link);
        let canonical;
        let directory;
        let existing = null;
        try { existing = await realpath(resolved); } catch { existing = null; }
        if (existing && inside(root, existing)) {
          const targetInfo = await stat(existing);
          if (!targetInfo.isDirectory() && !targetInfo.isFile()) throw Error('Unsupported agent link: ' + relative(root, path));
          canonical = existing;
          directory = targetInfo.isDirectory();
        } else if (previousRoot !== undefined) {
          const parts = windowsRelativeInside(resolved, previousRoot);
          if (parts === null || parts.length === 0) throw Error('External agent link: ' + relative(root, path));
          const mapped = join(root, ...parts);
          let targetInfo = null;
          try { targetInfo = await stat(mapped); } catch { targetInfo = null; }
          if (!targetInfo) throw Error('Agent link target is missing after move: ' + relative(root, path));
          if (!targetInfo.isDirectory() && !targetInfo.isFile()) throw Error('Unsupported agent link: ' + relative(root, path));
          canonical = await realpath(mapped);
          if (!inside(root, canonical)) throw Error('External agent link target: ' + relative(root, path));
          directory = targetInfo.isDirectory();
        } else {
          if (!isAbsolute(link) && !inside(root, resolved)) throw Error('External agent link: ' + relative(root, path));
          try { canonical = await realpath(resolved); } catch { throw Error('Agent link target is missing: ' + relative(root, path)); }
          if (!inside(root, canonical)) throw Error('External agent link target: ' + relative(root, path));
          const targetInfo = await stat(canonical);
          if (!targetInfo.isDirectory() && !targetInfo.isFile()) throw Error('Unsupported agent link: ' + relative(root, path));
          directory = targetInfo.isDirectory();
        }
        if (directory) links.push({ path, target: canonical });
      } else if (info.isDirectory()) await walk(path);
    }
  }
  await walk(root);
  for (const { path, target } of links) {
    await unlink(path);
    await symlink(target, path, 'junction');
  }
  for (const { path, target } of links) {
    if ((await realpath(path)).toLowerCase() !== target.toLowerCase() || !(await stat(path)).isDirectory()) throw Error('Agent link restoration failed: ' + relative(root, path));
  }
  return links.length;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const root = await realpath(dirname(fileURLToPath(import.meta.url)));
    const marker = join(root, '.windows-links-ready');
    const fromIndex = process.argv.indexOf('--from');
    let previousRoot;
    if (fromIndex >= 0) {
      previousRoot = process.argv[fromIndex + 1];
      if (!previousRoot || previousRoot.startsWith('--')) throw Error('Missing previous package root for --from');
    }
    if (previousRoot === undefined && process.argv.includes('--if-needed')) {
      try {
        if (await readFile(marker, 'utf8') === root && (await stat(join(root, 'node_modules/brc-shared/package.json'))).isFile()) process.exit(0);
      } catch {}
    }
    const count = await restoreWindowsAgentLinks(root, previousRoot === undefined ? {} : { previousRoot });
    await writeFile(marker, root);
    console.log('Verified Windows directory links: ' + count);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
