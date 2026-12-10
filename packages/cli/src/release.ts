import { constants } from "node:fs";
import { open, realpath, stat, lstat, link, unlink, writeFile, type FileHandle } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import {
  hashStream,
  importPublicKey,
  verifyPayload,
  type PublicKeySet,
  type PublicVerificationKey,
} from "@ota/security";
import { SignedReleaseManifestSchema, type SignedReleaseManifest } from "@ota/protocol";
import { CliError, EXIT_CODES, isRecord } from "./errors.js";
import { parseJsonUniqueKeys } from "./json.js";

export interface ReleaseValidation {
  directory: string;
  manifestPath: string;
  releaseId: string;
  applicationPublicId: string;
  platform: "ios" | "android";
  runtimeFingerprint: string;
  artifactCount: number;
  artifacts: Array<{ file: string; size: number; sha256: string; verified: true }>;
  signature: "verified";
}

function invalid(message: string, details?: Record<string, unknown>): never {
  throw new CliError("RELEASE_INVALID", message, EXIT_CODES.validation, details);
}

function isWithin(parent: string, child: string): boolean {
  const relativePath = relative(parent, child);
  return relativePath === "" || (!relativePath.startsWith(`..${sep}`) && relativePath !== ".." && !isAbsolute(relativePath));
}

export function importReleasePublicKeys(configured: Record<string, string> | undefined): PublicKeySet {
  if (!configured || Object.keys(configured).length === 0) {
    invalid("Release validation requires release.publicKeys with at least one trusted Ed25519 public key.");
  }
  const publicKeys = new Map<string, PublicVerificationKey>();
  for (const [keyId, pem] of Object.entries(configured)) {
    try {
      publicKeys.set(keyId, importPublicKey(pem));
    } catch {
      invalid(`release.publicKeys.${keyId} is not a valid Ed25519 SPKI public key. Private keys are not accepted.`);
    }
  }
  return publicKeys;
}

export function parseSignedManifest(value: unknown): SignedReleaseManifest {
  if (!isRecord(value) || !isRecord(value.signature)) invalid("Release manifest must contain a detached signature.");
  const result = SignedReleaseManifestSchema.safeParse(value);
  if (!result.success) {
    const issue = result.error.issues[0];
    invalid(`Release manifest does not match protocol v1: ${issue?.path.join(".") || "manifest"}.`);
  }
  return result.data;
}

export function verifyManifestSignature(manifest: SignedReleaseManifest, publicKeys: PublicKeySet): void {
  const { signature, ...signedPayload } = manifest;
  if (!verifyPayload(signedPayload, signature, publicKeys)) {
    invalid("Release manifest signature is invalid or its keyId is not trusted.", { keyId: manifest.keyId });
  }
}

/** Hash bytes from the already-opened descriptor whose metadata was checked with fstat(). */
export function hashOpenedArtifact(handle: FileHandle, expectedSize: number) {
  return hashStream(handle.createReadStream({ autoClose: false }), { maxBytes: expectedSize });
}

async function readManifestNoFollow(path: string): Promise<string> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = await handle.stat();
    if (!info.isFile() || info.size < 1 || info.size > 2 * 1024 * 1024) invalid("Release manifest must be a regular file within the permitted byte limit.");
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) invalid("Release manifest changed while it was being read.");
      offset += bytesRead;
    }
    const extra = Buffer.alloc(1);
    const { bytesRead } = await handle.read(extra, 0, 1, offset);
    const after = await handle.stat();
    if (bytesRead || after.size !== info.size || after.mtimeMs !== info.mtimeMs || after.ctimeMs !== info.ctimeMs) {
      invalid("Release manifest changed while it was being read.");
    }
    return bytes.toString("utf8");
  } catch (error) {
    if (error instanceof CliError) throw error;
    return invalid("Release manifest could not be read safely.");
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function validateRelease(
  target: string,
  configuredPublicKeys?: Record<string, string>,
): Promise<ReleaseValidation> {
  const publicKeys = importReleasePublicKeys(configuredPublicKeys);
  let targetInfo;
  try {
    targetInfo = await stat(target);
  } catch {
    invalid(`Release path was not found: ${target}`);
  }

  const directory = targetInfo.isDirectory() ? target : dirname(target);
  const manifestPath = targetInfo.isDirectory() ? resolve(target, "manifest.json") : target;
  let rootRealPath: string;
  let manifestRealPath: string;
  try {
    rootRealPath = await realpath(directory);
    manifestRealPath = await realpath(manifestPath);
  } catch {
    invalid(`Release manifest could not be found: ${manifestPath}`);
  }
  if (!isWithin(rootRealPath, manifestRealPath)) invalid("Release manifest must stay inside the release directory.");
  const manifestLocalPath = resolve(rootRealPath, relative(directory, manifestPath));
  if (manifestRealPath !== manifestLocalPath) invalid("Release manifest must not be a symbolic link.");

  let rawManifest: unknown;
  try {
    rawManifest = parseJsonUniqueKeys(await readManifestNoFollow(manifestLocalPath));
  } catch (error) {
    if (error instanceof CliError) throw error;
    if (error instanceof SyntaxError) invalid("Release manifest is not valid JSON.");
    invalid("Release manifest could not be parsed safely.");
  }
  const manifest = parseSignedManifest(rawManifest);
  verifyManifestSignature(manifest, publicKeys);

  const artifacts: ReleaseValidation["artifacts"] = [];
  const seenPaths = new Set<string>();
  const manifestArtifacts = manifest.artifacts;
  for (let index = 0; index < manifestArtifacts.length; index += 1) {
    const artifact = manifestArtifacts[index]!;
    const expectedHash = artifact.sha256;
    const file = artifact.path;
    const expectedSize = artifact.size;
    if (seenPaths.has(file)) invalid(`Artifact path is duplicated: ${file}`);
    seenPaths.add(file);

    const artifactPath = resolve(rootRealPath, file);
    if (!isWithin(rootRealPath, artifactPath)) invalid(`Artifact path escapes the release directory: ${file}`);
    let artifactRealPath: string;
    try {
      artifactRealPath = await realpath(artifactPath);
    } catch {
      invalid(`Artifact file was not found: ${file}`);
    }
    if (!isWithin(rootRealPath, artifactRealPath)) invalid(`Artifact resolves outside the release directory: ${file}`);
    if (artifactRealPath !== artifactPath) invalid(`Artifact must not use symbolic links: ${file}`);

    let handle: FileHandle | undefined;
    try {
      // fstat and hash use this same no-follow descriptor, so a path swap cannot change the file being verified.
      handle = await open(artifactPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const artifactInfo = await handle.stat();
      if (!artifactInfo.isFile()) invalid(`Artifact is not a regular file: ${file}`);
      if (artifactInfo.size !== expectedSize) {
        invalid(`Artifact size mismatch: ${file}`, { file, expectedSize, actualSize: artifactInfo.size });
      }
      const digest = await hashOpenedArtifact(handle, expectedSize);
      const after = await handle.stat();
      if (digest.size !== artifactInfo.size || after.size !== artifactInfo.size
        || after.mtimeMs !== artifactInfo.mtimeMs || after.ctimeMs !== artifactInfo.ctimeMs) {
        invalid(`Artifact changed while it was being hashed: ${file}`, { file, statSize: artifactInfo.size, hashedSize: digest.size });
      }
      if (digest.sha256 !== expectedHash) {
        invalid(`Artifact SHA-256 mismatch: ${file}`, { file, expectedSha256: expectedHash, actualSha256: digest.sha256 });
      }
      artifacts.push({ file, size: digest.size, sha256: digest.sha256, verified: true });
    } catch (error) {
      if (error instanceof CliError) throw error;
      invalid(`Artifact could not be opened and hashed safely: ${file}`);
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }

  return {
    directory: rootRealPath,
    manifestPath: manifestRealPath,
    releaseId: manifest.releaseId,
    applicationPublicId: manifest.application.publicId,
    platform: manifest.application.platform,
    runtimeFingerprint: manifest.runtime.fingerprint,
    artifactCount: artifacts.length,
    artifacts,
    signature: "verified",
  };
}

/** Verify the returned signed manifest and local artifact bytes before publishing the local manifest file.
 * A hard link is used for an atomic, no-overwrite final commit on the same filesystem.
 */
export async function saveVerifiedManifest(
  directory: string, manifest: SignedReleaseManifest, publicKeys: Record<string, string> | undefined,
): Promise<ReleaseValidation> {
  verifyManifestSignature(manifest, importReleasePublicKeys(publicKeys));
  const root = await realpath(directory).catch(() => invalid("Local release directory does not exist."));
  const info = await stat(root);
  if (!info.isDirectory()) invalid("Local release directory must be a directory.");
  const finalPath = resolve(root, "manifest.json");
  const temporaryPath = resolve(root, `.manifest-${randomUUID()}.json`);
  let created = false;
  try {
    try {
      const existing = await lstat(finalPath);
      if (existing) invalid("manifest.json already exists; validate it locally instead of overwriting it.");
    } catch (error) {
      if (!(error && typeof error === "object" && "code" in error && error.code === "ENOENT")) throw error;
    }
    await writeFile(temporaryPath, JSON.stringify(manifest, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    created = true;
    const validation = await validateRelease(temporaryPath, publicKeys);
    await link(temporaryPath, finalPath);
    return { ...validation, manifestPath: finalPath };
  } catch (error) {
    if (error instanceof CliError) throw error;
    return invalid("Could not save the verified manifest; the output directory must be writable and manifest.json must not exist.");
  } finally {
    if (created) await unlink(temporaryPath).catch(() => undefined);
  }
}
