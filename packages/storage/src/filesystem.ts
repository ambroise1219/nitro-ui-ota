import { constants } from "node:fs";
import {
  chmod,
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  realpath,
  rm,
} from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { makeReadOnlyAndSyncFile, syncDirectory } from "./durability.js";
import { ArtifactConflictError, ArtifactIntegrityError, ArtifactNotFoundError } from "./types.js";
import type { ArtifactMetadata, ArtifactStore, PutArtifactInput } from "./types.js";
import {
  assertSha256,
  createVerifyingStream,
  hashReadable,
  objectKeyForSha256,
  writeAndVerify,
} from "./stream.js";

export interface FileSystemArtifactStoreOptions {
  readonly rootDirectory: string;
}

export class FileSystemArtifactStore implements ArtifactStore {
  private readonly configuredRoot: string;

  constructor(options: FileSystemArtifactStoreOptions) {
    if (!options.rootDirectory || !isAbsolute(options.rootDirectory)) {
      throw new TypeError("rootDirectory must be an absolute path");
    }
    this.configuredRoot = resolve(options.rootDirectory);
  }

  async put(input: PutArtifactInput): Promise<ArtifactMetadata> {
    const key = objectKeyForSha256(input.sha256);
    const root = await this.ensureRoot();
    const temporaryRoot = await this.ensureDirectory(root, ".tmp");
    const temporaryDirectory = await mkdtemp(join(temporaryRoot, "upload-"));
    const temporaryFile = join(temporaryDirectory, "payload");

    try {
      await writeAndVerify(input, temporaryFile);
      await makeReadOnlyAndSyncFile(temporaryFile);
      const destination = await this.destinationPath(root, input.sha256, true);

      let published = false;
      try {
        // A hard link publishes the fully-written inode atomically and fails with EEXIST.
        // Unlike rename(), it can never replace an already-published artifact.
        await link(temporaryFile, destination);
        published = true;
      } catch (error) {
        if (!isErrorCode(error, "EEXIST")) throw error;
        await this.assertExistingMatches(destination, input);
      }
      if (published) await syncDirectory(dirname(destination));

      return {
        key,
        sha256: input.sha256,
        size: input.size,
      };
    } finally {
      await rm(temporaryDirectory, { recursive: true, force: true });
    }
  }

  async get(sha256: string) {
    assertSha256(sha256);
    const metadata = await this.head(sha256);
    if (!metadata) throw new ArtifactNotFoundError(sha256);

    const root = await this.ensureRoot();
    const filePath = await this.destinationPath(root, sha256, false);
    const fileHandle = await open(
      filePath,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const fileStats = await fileHandle.stat();
      if (!fileStats.isFile()) throw new ArtifactIntegrityError("Stored artifact is not a regular file");

      return createVerifyingStream(fileHandle.createReadStream({ autoClose: true, start: 0 }), {
        sha256: metadata.sha256,
        size: metadata.size,
      });
    } catch (error) {
      await fileHandle.close().catch(() => undefined);
      throw error;
    }
  }

  async head(sha256: string): Promise<ArtifactMetadata | null> {
    assertSha256(sha256);
    const root = await this.ensureRoot();
    let filePath: string;

    try {
      filePath = await this.destinationPath(root, sha256, false);
    } catch (error) {
      if (isErrorCode(error, "ENOENT")) return null;
      throw error;
    }

    let fileHandle;
    try {
      fileHandle = await open(
        filePath,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
    } catch (error) {
      if (isErrorCode(error, "ENOENT")) return null;
      throw error;
    }

    try {
      const stats = await fileHandle.stat();
      if (!stats.isFile()) throw new ArtifactIntegrityError("Stored artifact is not a regular file");

      const digest = await hashReadable(fileHandle.createReadStream({ autoClose: false, start: 0 }));
      if (digest.sha256 !== sha256 || digest.size !== stats.size) {
        throw new ArtifactIntegrityError("Stored artifact content no longer matches its content address");
      }

      return { key: objectKeyForSha256(sha256), sha256, size: digest.size };
    } finally {
      await fileHandle.close();
    }
  }

  private async ensureRoot(): Promise<string> {
    await mkdir(this.configuredRoot, { recursive: true, mode: 0o700 });
    const stats = await lstat(this.configuredRoot);
    if (!stats.isDirectory() || stats.isSymbolicLink()) {
      throw new ArtifactIntegrityError("Artifact root must be a real directory, not a symlink");
    }
    if ((stats.mode & 0o077) !== 0 || (stats.mode & 0o700) !== 0o700) {
      throw new ArtifactIntegrityError("Artifact root must be owner-only with mode 0700; secure it before use");
    }
    await syncDirectory(dirname(this.configuredRoot));
    return realpath(this.configuredRoot);
  }

  private async ensureDirectory(root: string, segment: string): Promise<string> {
    const directory = join(root, segment);
    let created = false;
    try {
      await mkdir(directory, { mode: 0o700 });
      created = true;
    } catch (error) {
      if (!isErrorCode(error, "EEXIST")) throw error;
    }

    const stats = await lstat(directory);
    if (!stats.isDirectory() || stats.isSymbolicLink()) {
      throw new ArtifactIntegrityError("Artifact storage contains an unexpected symlink or non-directory");
    }
    await chmod(directory, 0o700);
    if (created) await syncDirectory(dirname(directory));

    const canonicalDirectory = await realpath(directory);
    assertWithinRoot(root, canonicalDirectory);
    return canonicalDirectory;
  }

  private async destinationPath(root: string, sha256: string, createParents: boolean): Promise<string> {
    const segments = objectKeyForSha256(sha256).split("/");
    let parent = root;

    for (const segment of segments.slice(0, -1)) {
      if (createParents) {
        parent = await this.ensureDirectory(parent, segment);
      } else {
        const next = join(parent, segment);
        const stats = await lstat(next);
        if (!stats.isDirectory() || stats.isSymbolicLink()) {
          throw new ArtifactIntegrityError("Artifact path contains an unexpected symlink or non-directory");
        }
        await chmod(next, 0o700);
        parent = await realpath(next);
        assertWithinRoot(root, parent);
      }
    }

    const destination = join(parent, segments.at(-1)!);
    assertWithinRoot(root, destination);
    return destination;
  }

  private async assertExistingMatches(destination: string, input: PutArtifactInput): Promise<void> {
    let stats;
    try {
      stats = await lstat(destination);
    } catch (error) {
      if (isErrorCode(error, "ENOENT")) throw new ArtifactConflictError("Artifact destination changed during publication");
      throw error;
    }

    if (!stats.isFile() || stats.isSymbolicLink()) {
      throw new ArtifactConflictError("An immutable artifact path is occupied by a non-file object");
    }

    const fileHandle = await open(
      destination,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    let existing;
    try {
      existing = await hashReadable(fileHandle.createReadStream({ autoClose: false, start: 0 }));
    } finally {
      await fileHandle.close();
    }
    if (existing.sha256 !== input.sha256 || existing.size !== input.size) {
      throw new ArtifactConflictError("An immutable artifact already exists with different content");
    }
    await chmod(destination, 0o444);
  }
}

function assertWithinRoot(root: string, candidate: string): void {
  const relativePath = relative(root, candidate);
  if (relativePath === ".." || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath)) {
    throw new ArtifactIntegrityError("Resolved artifact path escapes the configured storage root");
  }
}

function isErrorCode(error: unknown, code: string): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === code;
}
