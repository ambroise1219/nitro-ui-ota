import { constants } from 'node:fs'
import { lstat, mkdir, mkdtemp, open, readdir, readlink, realpath, rename, rm, rmdir, symlink } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'

async function optionalStat(path: string) {
  try { return await lstat(path, { bigint: true }) }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw error
  }
}

async function syncEntry(path: string): Promise<void> {
  const info = await lstat(path, { bigint: true })
  if (!info.isFile() && !info.isDirectory()) throw new Error(`Unsupported generated entry: ${path}.`)
  if (info.isDirectory()) {
    for (const entry of await readdir(path)) await syncEntry(join(path, entry))
  }
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK |
    (info.isDirectory() ? constants.O_DIRECTORY : 0))
  try {
    const opened = await handle.stat({ bigint: true })
    if (info.dev !== opened.dev || info.ino !== opened.ino) throw new Error(`Generated entry changed: ${path}.`)
    await handle.sync()
  } finally { await handle.close() }
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try { await handle.sync() } finally { await handle.close() }
}

/**
 * Publish a complete immutable-by-convention sibling generation via a single
 * atomic symlink rename. Never delete a published generation: readers pin it.
 * Caller must own the output parent and must not concurrently mutate its paths.
 */
export async function publishGeneration(
  outputDirectory: string,
  prepare: (generation: string) => Promise<void>,
  checkDestination: (canonicalOutput: string) => Promise<void> = async () => {},
): Promise<string> {
  if (typeof constants.O_NOFOLLOW !== 'number' || typeof constants.O_DIRECTORY !== 'number') {
    throw new Error('Atomic generation publication requires POSIX filesystem semantics.')
  }
  await mkdir(dirname(outputDirectory), { recursive: true })
  const parent = await realpath(dirname(outputDirectory))
  const output = join(parent, basename(outputDirectory))
  const prefix = `.ota-${basename(output)}-generation-`
  const parentInfo = await lstat(parent, { bigint: true })
  const assertParent = async () => {
    const now = await lstat(parent, { bigint: true })
    if (!now.isDirectory() || parentInfo.dev !== now.dev || parentInfo.ino !== now.ino || await realpath(parent) !== parent) {
      throw new Error('Output parent changed during publication.')
    }
  }
  const checkExisting = async () => {
    const current = await optionalStat(output)
    if (!current) return false
    if (current.isDirectory()) {
      if ((await readdir(output)).length === 0) return true
      throw new Error('Legacy non-empty output directory cannot be atomically replaced. Choose a new outputDirectory or migrate it offline.')
    }
    if (!current.isSymbolicLink()) throw new Error('Output must be absent, empty, or a managed generation symlink.')
    const target = await readlink(output)
    if (basename(target) !== target || !target.startsWith(prefix) || !/^[A-Za-z0-9]{6}$/.test(target.slice(prefix.length))) {
      throw new Error('Output symlink does not point to a managed generation.')
    }
    const targetPath = join(parent, target)
    if (!(await optionalStat(targetPath))?.isDirectory() || await realpath(targetPath) !== targetPath) {
      throw new Error('Output symlink has an invalid generation target.')
    }
    return false
  }
  await checkDestination(output)
  await assertParent()
  await checkExisting()
  const generation = await mkdtemp(join(parent, prefix))
  // Unique link name inside a private directory prevents collisions between publishers.
  let switchDirectory: string | undefined
  let published = false
  try {
    switchDirectory = await mkdtemp(join(parent, '.ota-switch-'))
    const next = join(switchDirectory, 'next')
    await prepare(generation)
    await syncEntry(generation)
    await symlink(basename(generation), next, 'dir')
    await syncDirectory(switchDirectory)
    await assertParent()
    // Ensure the generation directory itself has reached disk before exposing it.
    await syncDirectory(parent)
    if (await checkExisting()) await rmdir(output)
    await rename(next, output)
    published = true
    await syncDirectory(parent)
    return generation
  } finally {
    // After rename the generation is reachable even if the durability sync failed.
    // Do not remove it, or any older generation a reader may have pinned.
    if (switchDirectory) await rm(switchDirectory, { recursive: true, force: true }).catch(() => {})
    if (!published) await rm(generation, { recursive: true, force: true }).catch(() => {})
  }
}
