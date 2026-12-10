import { lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from 'bun:test'
import { publishGeneration } from '../src/publication'

async function prepare(directory: string, marker: string, native = false) {
  await writeFile(join(directory, 'main.hbc'), marker)
  await writeFile(join(directory, 'runtime.json'), marker)
  await writeFile(join(directory, 'runtime.fingerprint'), marker)
  if (native) {
    await mkdir(join(directory, 'native-assets'))
    await writeFile(join(directory, 'native-assets', 'asset'), marker)
    await writeFile(join(directory, 'NitroUIFramework.c'), marker)
  }
}

test('publishes all artifacts via one alias and retains pinned generations across replacement', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-generation-test-')))
  try {
    const output = join(root, 'release')
    const old = await publishGeneration(output, (dir) => prepare(dir, 'first', true))
    expect((await lstat(output)).isSymbolicLink()).toBe(true)
    expect(await realpath(output)).toBe(old)
    expect(await readdir(output)).toContain('native-assets')
    const next = await publishGeneration(output, async (dir) => {
      await prepare(dir, 'second')
      // During preparation no new artifact can become visible via the alias.
      expect(await realpath(output)).toBe(old)
      expect(await readFile(join(output, 'main.hbc'), 'utf8')).toBe('first')
    })
    expect(next).not.toBe(old)
    expect(await realpath(output)).toBe(next)
    expect((await readdir(output)).sort()).toEqual(['main.hbc', 'runtime.fingerprint', 'runtime.json'])
    for (const name of ['main.hbc', 'runtime.json', 'runtime.fingerprint']) {
      expect(await readFile(join(next, name), 'utf8')).toBe('second')
      expect(await readFile(join(old, name), 'utf8')).toBe('first')
    }
    expect(await readFile(join(old, 'native-assets', 'asset'), 'utf8')).toBe('first')
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('failure while writing and failure while syncing leave the previous generation intact', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-generation-failure-')))
  try {
    const output = join(root, 'release')
    const old = await publishGeneration(output, (dir) => prepare(dir, 'old', true))
    const before = (await readdir(root)).sort()
    await expect(publishGeneration(output, async (dir) => {
      await writeFile(join(dir, 'main.hbc'), 'partial')
      throw new Error('injected write failure')
    })).rejects.toThrow('injected write failure')
    expect(await realpath(output)).toBe(old)
    expect((await readdir(root)).sort()).toEqual(before)
    await expect(publishGeneration(output, async (dir) => {
      await prepare(dir, 'unpublished')
      // A generated symlink is rejected by the durability walk before the switch.
      await symlink(join(old, 'main.hbc'), join(dir, 'unexpected'))
    })).rejects.toThrow('Unsupported generated entry')
    expect(await realpath(output)).toBe(old)
    expect((await readdir(root)).sort()).toEqual(before)
    expect(await readFile(join(output, 'runtime.fingerprint'), 'utf8')).toBe('old')
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('first failed publication exposes no output; pre-existing unmanaged paths are not replaced', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-generation-first-')))
  try {
    const output = join(root, 'release')
    await expect(publishGeneration(output, async (dir) => {
      await writeFile(join(dir, 'main.hbc'), 'partial')
      throw new Error('failure')
    })).rejects.toThrow('failure')
    expect(await readdir(root)).toEqual([])
    await mkdir(output)
    await writeFile(join(output, 'legacy.hbc'), 'legacy')
    await expect(publishGeneration(output, (dir) => prepare(dir, 'new'))).rejects.toThrow('Legacy non-empty')
    expect(await readFile(join(output, 'legacy.hbc'), 'utf8')).toBe('legacy')
    await rm(output, { recursive: true })
    await mkdir(output)
    const first = await publishGeneration(output, (dir) => prepare(dir, 'new'))
    expect(await realpath(output)).toBe(first)
    const unmanaged = join(root, 'unmanaged')
    await symlink(first, unmanaged)
    await expect(publishGeneration(unmanaged, (dir) => prepare(dir, 'new'))).rejects.toThrow('managed generation')
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('concurrent publishers retain both complete generations and expose one complete result', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-generation-concurrent-')))
  try {
    const output = join(root, 'release')
    const [a, b] = await Promise.all([
      publishGeneration(output, (dir) => prepare(dir, 'a')),
      publishGeneration(output, (dir) => prepare(dir, 'b')),
    ])
    const current = await realpath(output)
    expect([a, b]).toContain(current)
    for (const [generation, marker] of [[a, 'a'], [b, 'b']] as const) {
      for (const name of ['main.hbc', 'runtime.json', 'runtime.fingerprint']) {
        expect(await readFile(join(generation, name), 'utf8')).toBe(marker)
      }
    }
  } finally { await rm(root, { recursive: true, force: true }) }
})
