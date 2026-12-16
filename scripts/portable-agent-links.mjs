import { lstat, readdir, readlink, realpath, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const inside = (root, path) => {
  const rel = relative(root, path);
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep);
};

// pnpm --legacy deploy can leave the workspace package's own alias pointing
// back to packages/agent. It is not a dependency of the deployed agent.
export async function preparePortableLinks(packageDir, workspaceAgent) {
  const root = await realpath(packageDir);
  const source = await realpath(workspaceAgent);
  const selfAlias = join(root, 'node_modules', '.pnpm', 'node_modules', 'brc-agent');

  async function walk(dir) {
    for (const name of await readdir(dir)) {
      const path = join(dir, name);
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const target = await realpath(path);
        if (path === selfAlias && target === source && !inside(root, target)) {
          await unlink(path);
          continue;
        }
        const link = await readlink(path);
        // Windows pnpm junctions can have absolute in-tree targets. Linux tar
        // archives, however, must contain only relative, in-tree symlinks.
        if (!inside(root, target) || (process.platform !== 'win32' &&
            (isAbsolute(link) || !inside(root, resolve(dirname(path), link))))) {
          throw Error('Non-portable agent link: ' + relative(root, path));
        }
      } else if (info.isDirectory()) {
        await walk(path);
      }
    }
  }
  await walk(root);
}
