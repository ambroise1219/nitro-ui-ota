import { constants, type BigIntStats } from 'node:fs'
import { lstat, open, realpath, readdir } from 'node:fs/promises'
import { isAbsolute, join, relative, sep } from 'node:path'

type Entry = { path: string; info: BigIntStats }
export type ContainedSnapshot = readonly Entry[]

function sameInode(a: BigIntStats, b: BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino
}

function sameFile(a: BigIntStats, b: BigIntStats): boolean {
  return sameInode(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs
}

function changed(path: string): never {
  throw new Error(`Refusing to fingerprint a symlink, non-regular entry or changed inode: ${path}.`)
}

/** The root must already be canonical. Never resolve away child symlinks. */
export async function snapshotContainedPath(root: string, path: string): Promise<ContainedSnapshot> {
  const rel = relative(root, path)
  if (isAbsolute(rel) || rel === '..' || rel.startsWith(`..${sep}`)) {
    throw new Error(`Path ${path} resolves outside the application project.`)
  }
  const paths = [root]
  for (const part of rel ? rel.split(sep) : []) paths.push(join(paths.at(-1)!, part))
  const entries: Entry[] = []
  for (let i = 0; i < paths.length; i++) {
    const current = paths[i]!
    const info = await lstat(current, { bigint: true })
    if (info.isSymbolicLink() || ((i === 0 || i < paths.length - 1) && !info.isDirectory())) changed(current)
    entries.push({ path: current, info })
  }
  await verifySnapshot(entries)
  return entries
}

export async function verifySnapshot(snapshot: ContainedSnapshot): Promise<void> {
  for (const { path, info } of snapshot) {
    const current = await lstat(path, { bigint: true })
    if (current.isSymbolicLink() || !sameInode(info, current) ||
        !sameFile(info, current)) changed(path)
  }
  const leaf = snapshot.at(-1)!
  if (await realpath(leaf.path) !== leaf.path) changed(leaf.path)
}

function flags(directory = false): number {
  if (typeof constants.O_NOFOLLOW !== 'number' || (directory && typeof constants.O_DIRECTORY !== 'number')) {
    throw new Error('Safe fingerprinting requires POSIX no-follow file/directory handles.')
  }
  return constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | (directory ? constants.O_DIRECTORY : 0)
}

export async function readContainedFile(snapshot: ContainedSnapshot): Promise<Buffer> {
  const leaf = snapshot.at(-1)!
  if (!leaf.info.isFile()) changed(leaf.path)
  await verifySnapshot(snapshot)
  const handle = await open(leaf.path, flags())
  try {
    const before = await handle.stat({ bigint: true })
    if (!before.isFile() || !sameFile(leaf.info, before)) changed(leaf.path)
    await verifySnapshot(snapshot)
    const bytes = await handle.readFile()
    const after = await handle.stat({ bigint: true })
    if (!sameFile(before, after) || BigInt(bytes.length) !== after.size) changed(leaf.path)
    await verifySnapshot(snapshot)
    return bytes
  } finally {
    await handle.close()
  }
}

export async function readContainedDirectory(snapshot: ContainedSnapshot) {
  const leaf = snapshot.at(-1)!
  if (!leaf.info.isDirectory()) changed(leaf.path)
  await verifySnapshot(snapshot)
  const handle = await open(leaf.path, flags(true))
  try {
    const before = await handle.stat({ bigint: true })
    if (!before.isDirectory() || !sameFile(leaf.info, before)) changed(leaf.path)
    await verifySnapshot(snapshot)
    const entries = await readdir(leaf.path, { withFileTypes: true })
    await verifySnapshot(snapshot)
    if (!sameFile(before, await handle.stat({ bigint: true }))) changed(leaf.path)
    return entries
  } finally {
    await handle.close()
  }
}

export async function readFileWithin(root: string, path: string): Promise<Buffer> {
  return readContainedFile(await snapshotContainedPath(root, path))
}

/** Ensure a child still belongs to the directory observed during enumeration. */
export async function snapshotChild(parent: ContainedSnapshot, path: string): Promise<ContainedSnapshot> {
  await verifySnapshot(parent)
  const child = await snapshotContainedPath(parent[0]!.path, path)
  for (let i = 0; i < parent.length; i++) {
    if (child[i]?.path !== parent[i]!.path || !sameFile(child[i]!.info, parent[i]!.info)) changed(path)
  }
  await verifySnapshot(parent)
  return child
}
