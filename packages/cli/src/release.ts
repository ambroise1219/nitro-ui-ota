import { constants } from "node:fs";
import { open, realpath, stat, type FileHandle } from "node:fs/promises";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import {
  hashStream,
  importPublicKey,
  verifyPayload,
  type PublicKeySet,
  type PublicVerificationKey,
} from "@ota/security";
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

function requiredString(value: unknown, label: string, maxLength = 4096): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > maxLength) {
    invalid(`${label} must be a non-empty string of at most ${maxLength} characters.`);
  }
  return value;
}

function assertAllowedKeys(value: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) invalid(`${label} contains an unsupported field: ${key}.`);
  }
}

function requiredHash(value: unknown, label: string): string {
  const hash = requiredString(value, label, 64);
  if (!/^[a-f0-9]{64}$/.test(hash)) invalid(`${label} must contain 64 lowercase hexadecimal characters.`);
  return hash;
}

function isWithin(parent: string, child: string): boolean {
  const relativePath = relative(parent, child);
  return relativePath === "" || (!relativePath.startsWith(`..${sep}`) && relativePath !== ".." && !isAbsolute(relativePath));
}

function importReleasePublicKeys(configured: Record<string, string> | undefined): PublicKeySet {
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

function validateManifestShape(manifest: unknown): asserts manifest is Record<string, unknown> {
  if (!isRecord(manifest)) invalid("Release manifest must be a JSON object.");
  assertAllowedKeys(
    manifest,
    ["schemaVersion", "releaseId", "application", "runtime", "artifacts", "createdAt", "source", "keyId", "signature"],
    "Release manifest",
  );
  if (manifest.schemaVersion !== 1) invalid("Release manifest schemaVersion must be 1.");
  const releaseId = requiredString(manifest.releaseId, "releaseId", 84);
  if (!/^rel_[A-Za-z0-9_-]{8,80}$/.test(releaseId)) invalid("releaseId has an invalid protocol v1 format.");

  if (!isRecord(manifest.application)) invalid("application must be an object.");
  assertAllowedKeys(manifest.application, ["publicId", "platform"], "application");
  const publicId = requiredString(manifest.application.publicId, "application.publicId", 89);
  if (!/^app_pub_[A-Za-z0-9_-]{16,80}$/.test(publicId)) invalid("application.publicId has an invalid protocol v1 format.");
  if (manifest.application.platform !== "ios" && manifest.application.platform !== "android") {
    invalid("application.platform must be ios or android.");
  }

  if (!isRecord(manifest.runtime)) invalid("runtime must be an object.");
  assertAllowedKeys(manifest.runtime, ["fingerprint", "bundleFormat", "frameworkId"], "runtime");
  const runtimeFingerprint = requiredString(manifest.runtime.fingerprint, "runtime.fingerprint", 71);
  if (!/^sha256:[a-f0-9]{64}$/.test(runtimeFingerprint)) invalid("runtime.fingerprint must use the sha256:<64 lowercase hex> format.");
  requiredString(manifest.runtime.bundleFormat, "runtime.bundleFormat", 80);
  const frameworkId = requiredString(manifest.runtime.frameworkId, "runtime.frameworkId", 71);
  if (!/^sha256:[a-f0-9]{64}$/.test(frameworkId)) invalid("runtime.frameworkId must use the sha256:<64 lowercase hex> format.");

  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length < 1 || manifest.artifacts.length > 256) {
    invalid("artifacts must contain between 1 and 256 entries.");
  }
  const artifactIds = new Set<string>();
  for (let index = 0; index < manifest.artifacts.length; index += 1) {
    const artifact = manifest.artifacts[index];
    if (!isRecord(artifact)) invalid(`artifacts[${index}] must be an object.`);
    assertAllowedKeys(artifact, ["artifactId", "kind", "sha256", "size", "contentType", "path"], `artifacts[${index}]`);
    const sha256 = requiredHash(artifact.sha256, `artifacts[${index}].sha256`);
    const artifactId = requiredString(artifact.artifactId, `artifacts[${index}].artifactId`, 71);
    if (artifactId !== `sha256:${sha256}`) invalid(`artifacts[${index}].artifactId must be derived from sha256.`);
    if (artifactIds.has(artifactId)) invalid(`Duplicate artifact ID: ${artifactId}.`);
    artifactIds.add(artifactId);
    if (artifact.kind !== "bundle" && artifact.kind !== "asset-pack" && artifact.kind !== "asset") {
      invalid(`artifacts[${index}].kind is not supported by protocol v1.`);
    }
    if (!Number.isSafeInteger(artifact.size) || Number(artifact.size) < 1) {
      invalid(`artifacts[${index}].size must be a positive safe integer.`);
    }
    requiredString(artifact.contentType, `artifacts[${index}].contentType`, 255);
    const path = requiredString(artifact.path, `artifacts[${index}].path`, 140);
    if (path !== `sha256/${sha256.slice(0, 2)}/${sha256}`) {
      invalid(`artifacts[${index}].path must be the content-addressed path derived from sha256.`);
    }
  }

  const createdAt = requiredString(manifest.createdAt, "createdAt", 64);
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(createdAt)
    || !Number.isFinite(Date.parse(createdAt))
  ) {
    invalid("createdAt must be an ISO 8601 timestamp with an explicit timezone.");
  }
  if (!isRecord(manifest.source)) invalid("source must be an object.");
  assertAllowedKeys(manifest.source, ["commit", "buildId"], "source");
  requiredString(manifest.source.commit, "source.commit", 128);
  requiredString(manifest.source.buildId, "source.buildId", 128);

  const keyId = requiredString(manifest.keyId, "keyId", 128);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(keyId)) invalid("keyId has an invalid protocol v1 format.");
  if (!isRecord(manifest.signature)) invalid("Release manifest must contain a detached signature.");
  assertAllowedKeys(manifest.signature, ["algorithm", "keyId", "signature"], "signature");
  if (manifest.signature.algorithm !== "Ed25519") invalid("signature.algorithm must be Ed25519.");
  if (manifest.signature.keyId !== keyId) invalid("signature.keyId must match the manifest keyId.");
  if (typeof manifest.signature.signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(manifest.signature.signature)) {
    invalid("signature.signature must be a 64-byte Ed25519 Base64URL value.");
  }
}

function verifyManifestSignature(manifest: Record<string, unknown>, publicKeys: PublicKeySet): void {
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
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const info = await handle.stat();
    if (!info.isFile()) invalid("Release manifest is not a regular file.");
    return await handle.readFile("utf8");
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

  let manifest: unknown;
  try {
    manifest = parseJsonUniqueKeys(await readManifestNoFollow(manifestRealPath));
  } catch (error) {
    if (error instanceof CliError) throw error;
    if (error instanceof SyntaxError) invalid("Release manifest is not valid JSON.");
    invalid("Release manifest could not be parsed safely.");
  }
  validateManifestShape(manifest);
  verifyManifestSignature(manifest, publicKeys);

  const artifacts: ReleaseValidation["artifacts"] = [];
  const seenPaths = new Set<string>();
  const manifestArtifacts = manifest.artifacts as unknown[];
  for (let index = 0; index < manifestArtifacts.length; index += 1) {
    const artifact = manifestArtifacts[index] as Record<string, unknown>;
    const expectedHash = artifact.sha256 as string;
    const file = artifact.path as string;
    const expectedSize = artifact.size as number;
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

    let handle: FileHandle | undefined;
    try {
      // fstat and hash use this same no-follow descriptor, so a path swap cannot change the file being verified.
      handle = await open(artifactRealPath, constants.O_RDONLY | constants.O_NOFOLLOW);
      const artifactInfo = await handle.stat();
      if (!artifactInfo.isFile()) invalid(`Artifact is not a regular file: ${file}`);
      if (artifactInfo.size !== expectedSize) {
        invalid(`Artifact size mismatch: ${file}`, { file, expectedSize, actualSize: artifactInfo.size });
      }
      const digest = await hashOpenedArtifact(handle, expectedSize);
      if (digest.size !== artifactInfo.size) {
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
    releaseId: manifest.releaseId as string,
    applicationPublicId: (manifest.application as Record<string, unknown>).publicId as string,
    platform: (manifest.application as Record<string, unknown>).platform as "ios" | "android",
    runtimeFingerprint: (manifest.runtime as Record<string, unknown>).fingerprint as string,
    artifactCount: artifacts.length,
    artifacts,
    signature: "verified",
  };
}
