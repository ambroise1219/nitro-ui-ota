import { createReadStream } from "node:fs";
import { realpath, stat, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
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
  signature: "absent" | "present-not-verified";
}

function invalid(message: string, details?: Record<string, unknown>): never {
  throw new CliError("RELEASE_INVALID", message, EXIT_CODES.validation, details);
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) invalid(`${label} must be a non-empty string.`);
  return value;
}

function requiredHash(value: unknown, label: string): string {
  const hash = requiredString(value, label).toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(hash)) invalid(`${label} must contain 64 hexadecimal characters.`);
  return hash;
}

async function hashFile(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk as Uint8Array);
  return hash.digest("hex");
}

function isWithin(parent: string, child: string): boolean {
  const relativePath = relative(parent, child);
  return relativePath === "" || (!relativePath.startsWith(`..${sep}`) && relativePath !== ".." && !isAbsolute(relativePath));
}

export async function validateRelease(target: string): Promise<ReleaseValidation> {
  let targetInfo;
  try { targetInfo = await stat(target); }
  catch { invalid(`Release path was not found: ${target}`); }

  const directory = targetInfo.isDirectory() ? target : dirname(target);
  const manifestPath = targetInfo.isDirectory() ? resolve(target, "manifest.json") : target;
  let rootRealPath: string;
  let manifestRealPath: string;
  try {
    rootRealPath = await realpath(directory);
    manifestRealPath = await realpath(manifestPath);
  } catch { invalid(`Release manifest could not be found: ${manifestPath}`); }
  if (!isWithin(rootRealPath, manifestRealPath)) invalid("Release manifest must stay inside the release directory.");

  let manifest: unknown;
  try { manifest = parseJsonUniqueKeys(await readFile(manifestRealPath, "utf8")); }
  catch (error) {
    if (error instanceof SyntaxError) invalid("Release manifest is not valid JSON.");
    invalid("Release manifest could not be read.");
  }
  if (!isRecord(manifest)) invalid("Release manifest must be a JSON object.");
  if (manifest.schemaVersion !== 1) invalid("Release manifest schemaVersion must be 1.");
  const releaseId = requiredString(manifest.releaseId, "releaseId");

  if (!isRecord(manifest.application)) invalid("application must be an object.");
  const applicationPublicId = requiredString(manifest.application.publicId, "application.publicId");
  const platform = manifest.application.platform;
  if (platform !== "ios" && platform !== "android") invalid("application.platform must be ios or android.");

  if (!isRecord(manifest.runtime)) invalid("runtime must be an object.");
  const runtimeFingerprint = requiredString(manifest.runtime.fingerprint, "runtime.fingerprint");
  if (!/^sha256:[a-f0-9]{64}$/i.test(runtimeFingerprint)) invalid("runtime.fingerprint must use the sha256:<64 hex characters> format.");
  requiredString(manifest.runtime.bundleFormat, "runtime.bundleFormat");
  const frameworkId = requiredString(manifest.runtime.frameworkId, "runtime.frameworkId");
  if (!/^sha256:[a-f0-9]{64}$/i.test(frameworkId)) invalid("runtime.frameworkId must use the sha256:<64 hex characters> format.");

  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) invalid("artifacts must be a non-empty array.");
  const artifacts: ReleaseValidation["artifacts"] = [];
  const seenFiles = new Set<string>();
  for (let index = 0; index < manifest.artifacts.length; index += 1) {
    const artifact = manifest.artifacts[index];
    if (!isRecord(artifact)) invalid(`artifacts[${index}] must be an object.`);
    requiredString(artifact.artifactId, `artifacts[${index}].artifactId`);
    requiredString(artifact.kind, `artifacts[${index}].kind`);
    requiredString(artifact.contentType, `artifacts[${index}].contentType`);
    const expectedHash = requiredHash(artifact.sha256, `artifacts[${index}].sha256`);
    if (!Number.isSafeInteger(artifact.size) || Number(artifact.size) < 1) invalid(`artifacts[${index}].size must be a positive integer.`);
    const file = requiredString(artifact.file ?? artifact.path, `artifacts[${index}].file or path`);
    if (isAbsolute(file) || file.includes("\\") || file.split("/").some((part) => part === ".." || part === "")) invalid(`Artifact path must be a safe relative path: ${file}`);
    if (seenFiles.has(file)) invalid(`Artifact path is duplicated: ${file}`);
    seenFiles.add(file);

    const artifactPath = resolve(rootRealPath, file);
    if (!isWithin(rootRealPath, artifactPath)) invalid(`Artifact path escapes the release directory: ${file}`);
    let artifactRealPath: string;
    let artifactInfo;
    try {
      artifactRealPath = await realpath(artifactPath);
      artifactInfo = await stat(artifactRealPath);
    } catch { invalid(`Artifact file was not found: ${file}`); }
    if (!isWithin(rootRealPath, artifactRealPath)) invalid(`Artifact resolves outside the release directory: ${file}`);
    if (!artifactInfo.isFile()) invalid(`Artifact is not a regular file: ${file}`);
    if (artifactInfo.size !== artifact.size) invalid(`Artifact size mismatch: ${file}`, { file, expectedSize: artifact.size, actualSize: artifactInfo.size });

    let actualHash: string;
    try { actualHash = await hashFile(artifactRealPath); }
    catch { invalid(`Artifact could not be read for hashing: ${file}`); }
    if (actualHash !== expectedHash) invalid(`Artifact SHA-256 mismatch: ${file}`, { file, expectedSha256: expectedHash, actualSha256: actualHash });
    if (artifact.artifactId !== `sha256:${expectedHash}`) invalid(`Artifact ID does not match its SHA-256 digest: ${file}`, { file });
    artifacts.push({ file, size: artifactInfo.size, sha256: actualHash, verified: true });
  }

  return {
    directory: rootRealPath,
    manifestPath: manifestRealPath,
    releaseId,
    applicationPublicId,
    platform,
    runtimeFingerprint: runtimeFingerprint.toLowerCase(),
    artifactCount: artifacts.length,
    artifacts,
    signature: manifest.signature === undefined ? "absent" : "present-not-verified",
  };
}
