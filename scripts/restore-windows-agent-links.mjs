import { lstat, readdir, readlink, realpath, stat, symlink, unlink, readFile, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const inside = (root, path) => {
  const rel = relative(root, path);
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep);
};

// Windows bsdtar can restore directory symlinks as file symlinks. Validate the
// complete link graph first, then restore directory links as local junctions.
// No dependency or path outside this extracted package is touched.
export async function restoreWindowsAgentLinks(packageDir) {
  if (process.platform !== 'win32') throw Error('Windows packages only');
  const root = await realpath(packageDir);
  const links = [];
  async function walk(dir) {
    for (const name of await readdir(dir)) {
      const path = join(dir, name);
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const link = await readlink(path);
        const target = resolve(dirname(path), link);
        // Absolute junction targets can use a Windows namespace, short path
        // or another alias for the same physical package directory.
        if (!isAbsolute(link) && !inside(root, target)) throw Error('External agent link: ' + relative(root, path));
        const canonical = await realpath(target);
        if (!inside(root, canonical)) throw Error('External agent link target: ' + relative(root, path));
        const targetInfo = await stat(canonical);
        if (!targetInfo.isDirectory() && !targetInfo.isFile()) throw Error('Unsupported agent link: ' + relative(root, path));
        if (targetInfo.isDirectory()) links.push({path, target: canonical});
      } else if (info.isDirectory()) await walk(path);
    }
  }
  await walk(root);
  for (const {path, target} of links) {
    await unlink(path);
    await symlink(target, path, 'junction');
  }
  for (const {path, target} of links) {
    if (await realpath(path) !== target || !(await stat(path)).isDirectory()) throw Error('Agent link restoration failed: ' + relative(root, path));
  }
  return links.length;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = await realpath(dirname(fileURLToPath(import.meta.url)));
  const marker = join(root, '.windows-links-ready');
  if (process.argv.includes('--if-needed')) {
    try {
      if (await readFile(marker, 'utf8') === root && (await stat(join(root, 'node_modules/brc-shared/package.json'))).isFile()) process.exit(0);
    } catch {}
  }
  const count = await restoreWindowsAgentLinks(root);
  await writeFile(marker, root);
  console.log('Verified Windows directory links: ' + count);
}