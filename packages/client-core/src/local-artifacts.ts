import { createHash, randomUUID } from 'node:crypto'
import {
  closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync,
  mkdtempSync, openSync, readSync, realpathSync, rmSync, writeSync, fchmodSync, readdirSync,
} from 'node:fs'
import { dirname, isAbsolute, join } from 'node:path'

export type DownloadBody = Uint8Array | AsyncIterable<Uint8Array>
export interface ArtifactDigest { sha256: string; size: number }

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code
}

/** The local client owns a private directory. Its parent must be trusted. */
export function privateDirectory(path: string, create = true): string {
  if (!isAbsolute(path)) throw new Error('OTA storage requires an absolute directory')
  let created = false
  if (create) {
    try {
      mkdirSync(path, { mode: 0o700 })
      created = true
    } catch (error) {
      if (errorCode(error) !== 'EEXIST') throw error
    }
  }
  const stat = lstatSync(path)
  if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o777) !== 0o700 ||
      (process.getuid !== undefined && stat.uid !== process.getuid())) {
    throw new Error('OTA storage directory must be private, owner-controlled and not a symlink')
  }
  const real = realpathSync(path)
  if (created) syncDirectory(dirname(real))
  return real
}

export function syncDirectory(path: string): void {
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try { fsyncSync(fd) } finally { closeSync(fd) }
}

/** Verify the bytes from the same open descriptor that was checked. */
export function verifyFile(path: string, expected: ArtifactDigest): boolean {
  let fd: number | undefined
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    const stat = fstatSync(fd)
    if (!stat.isFile() || stat.size !== expected.size ||
        (stat.mode & 0o222) !== 0) return false
    const hash = createHash('sha256')
    const buffer = Buffer.allocUnsafe(64 * 1024)
    let size = 0
    for (;;) {
      const length = readSync(fd, buffer, 0, buffer.length, null)
      if (!length) break
      size += length
      if (size > expected.size) return false
      hash.update(buffer.subarray(0, length))
    }
    return size === expected.size && hash.digest('hex') === expected.sha256
  } catch {
    return false
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

export class ArtifactIntegrityError extends Error {
  constructor() { super('Downloaded artifact failed integrity verification'); this.name = 'ArtifactIntegrityError' }
}

/**
 * Create-only publication in a trusted private root. Partial downloads are never
 * visible at their final content address. A crash can leave an unreferenced file;
 * no caller can activate one until the state transaction commits.
 */
export class LocalArtifacts {
  readonly root: string

  constructor(directory: string) {
    this.root = privateDirectory(join(directory, 'artifacts'))
    syncDirectory(directory)
    this.cleanAbandonedDownloads()
  }

  private cleanAbandonedDownloads(): void {
    let removed = false
    for (const name of readdirSync(this.root)) {
      const match = /^\.download-([1-9][0-9]*)-[A-Za-z0-9]+$/.exec(name)
      if (!match) continue
      const pid = Number(match[1])
      if (!Number.isSafeInteger(pid) || pid > 2147483647) continue
      try {
        process.kill(pid, 0)
        continue
      } catch (error) {
        // EPERM and other errors do not prove the owner is dead. PID reuse
        // can delay cleanup, but cannot delete another live download.
        if (errorCode(error) !== 'ESRCH') continue
      }
      const path = join(this.root, name)
      try {
        const stat = lstatSync(path)
        if (!stat.isDirectory() || stat.isSymbolicLink()) continue
        rmSync(path, { recursive: true, force: true })
        removed = true
      } catch (error) {
        if (errorCode(error) !== 'ENOENT') throw error
      }
    }
    if (removed) syncDirectory(this.root)
  }

  path(sha256: string): string {
    if (!/^[a-f0-9]{64}$/.test(sha256)) throw new Error('Invalid content address')
    return join(this.root, sha256)
  }

  verify(digest: ArtifactDigest): boolean {
    return verifyFile(this.path(digest.sha256), digest)
  }

  async put(expected: ArtifactDigest, download: () => Promise<DownloadBody>): Promise<void> {
    const destination = this.path(expected.sha256)
    try {
      lstatSync(destination)
      if (!this.verify(expected)) throw new ArtifactIntegrityError()
      syncDirectory(this.root)
      return
    } catch (error) {
      if (errorCode(error) !== 'ENOENT') throw error
    }

    const temporary = mkdtempSync(join(this.root, `.download-${process.pid}-`))
    const file = join(temporary, randomUUID())
    let fd: number | undefined
    try {
      fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
      const hash = createHash('sha256')
      let size = 0
      const source = await download()
      const chunks = source instanceof Uint8Array ? [source] : source
      for await (const chunk of chunks) {
        if (!(chunk instanceof Uint8Array)) throw new ArtifactIntegrityError()
        const bytes = Buffer.from(chunk)
        size += bytes.byteLength
        if (!Number.isSafeInteger(size) || size > expected.size) throw new ArtifactIntegrityError()
        hash.update(bytes)
        for (let offset = 0; offset < bytes.length;) {
          const written = writeSync(fd, bytes, offset, bytes.length - offset)
          if (written <= 0) throw new Error('Could not write artifact')
          offset += written
        }
      }
      if (size !== expected.size || hash.digest('hex') !== expected.sha256) throw new ArtifactIntegrityError()
      fchmodSync(fd, 0o400)
      fsyncSync(fd)
      closeSync(fd)
      fd = undefined
      try {
        linkSync(file, destination)
      } catch (error) {
        if (errorCode(error) !== 'EEXIST') throw error
        // A concurrent downloader can publish the identical digest first.
        if (!this.verify(expected)) throw new ArtifactIntegrityError()
      }
      rmSync(temporary, { recursive: true, force: true })
      syncDirectory(this.root)
    } finally {
      if (fd !== undefined) closeSync(fd)
      rmSync(temporary, { recursive: true, force: true })
    }
  }
}
