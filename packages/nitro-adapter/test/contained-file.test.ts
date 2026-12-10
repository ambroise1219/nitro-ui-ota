import { mkdtemp, mkdir, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from 'bun:test'
import { readContainedFile, readContainedDirectory, snapshotContainedPath } from '../src/contained-file'
import { hashDirectory } from '../src/project'

test('fingerprint rejects a file replaced after its inode was enumerated', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-file-race-')))
  try {
    const path = join(root, 'source.swift')
    await writeFile(path, 'original')
    const snap = await snapshotContainedPath(root, path)
    await rename(path, join(root, 'old.swift'))
    await writeFile(path, 'replaced')
    await expect(readContainedFile(snap)).rejects.toThrow('changed inode')
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('fingerprint rejects a parent swapped for a symlink or different directory', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-parent-race-')))
  const outside = await realpath(await mkdtemp(join(tmpdir(), 'ota-outside-')))
  try {
    const parent = join(root, 'native')
    const file = join(parent, 'source.swift')
    await mkdir(parent)
    await writeFile(file, 'original')
    await writeFile(join(outside, 'source.swift'), 'outside')
    const snap = await snapshotContainedPath(root, file)
    const dirSnap = await snapshotContainedPath(root, parent)
    await rename(parent, join(root, 'previous'))
    await symlink(outside, parent)
    await expect(readContainedFile(snap)).rejects.toThrow('changed inode')
    await expect(readContainedDirectory(dirSnap)).rejects.toThrow('changed inode')
    await expect(hashDirectory(root)).rejects.toThrow('symlink')
    await rm(parent)
    await mkdir(parent)
    await writeFile(file, 'replacement')
    await expect(readContainedFile(snap)).rejects.toThrow('changed inode')
  } finally {
    await rm(root, { recursive: true, force: true })
    await rm(outside, { recursive: true, force: true })
  }
})

test('same-inode modification after enumeration fails closed', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'ota-file-mutation-')))
  try {
    const path = join(root, 'source.swift')
    await writeFile(path, 'original')
    const snap = await snapshotContainedPath(root, path)
    await writeFile(path, 'longer modified contents')
    await expect(readContainedFile(snap)).rejects.toThrow('changed inode')
  } finally { await rm(root, { recursive: true, force: true }) }
})
