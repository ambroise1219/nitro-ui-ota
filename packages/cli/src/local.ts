import { constants } from "node:fs";
import { open, mkdir, writeFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { buildNitroBundle, assertRuntimeCompatible, readHbcHeader, type RuntimeDescriptor } from "@ota/nitroui-adapter";
import { canonicalizeJson, hashBytes, signPayload, verifyPayload } from "@ota/security";
import { ArtifactSchema, IdentifierSchema, DetachedSignatureSchema, type Artifact, type DetachedSignature } from "@ota/protocol";
import { CliError, EXIT_CODES, isRecord } from "./errors.js";
import { parseJsonUniqueKeys } from "./json.js";
import { readValidatedRuntimeDescriptor, validateRuntimeDescriptor } from "./runtime-descriptor.js";

export const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function invalid(message: string): never {
  throw new CliError("LOCAL_VALIDATION_FAILED", message, EXIT_CODES.validation);
}

/** A bounded snapshot from a single, no-follow regular file descriptor. */
export async function readRegularFile(path: string, maxBytes: number, privateFile = false): Promise<Buffer> {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat();
    if (!before.isFile() || before.size < 1 || before.size > maxBytes) invalid("File must be regular, non-empty and within the permitted byte limit.");
    if (privateFile && process.platform !== "win32" && ((before.mode & 0o077) !== 0 || (process.getuid && before.uid !== process.getuid()))) {
      invalid("Signing key file must be owned by the current user and inaccessible to group/other users (chmod 600).");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) invalid("File changed while being read.");
      offset += bytesRead;
    }
    const extra = Buffer.alloc(1);
    const { bytesRead } = await handle.read(extra, 0, 1, offset);
    const after = await handle.stat();
    if (bytesRead !== 0 || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) invalid("File changed while being read.");
    return bytes;
  } catch (error) {
    if (error instanceof CliError) throw error;
    return invalid(privateFile ? "Signing key file could not be read safely." : "File could not be read safely.");
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export interface RuntimeProvenance {
  schemaVersion: 1;
  applicationId: string;
  runtime: RuntimeDescriptor;
  keyId: string;
  signature: DetachedSignature;
}

export function parseRuntimeProvenance(value: unknown): RuntimeProvenance {
  if (!isRecord(value) || Object.keys(value).length !== 5 || value.schemaVersion !== 1 ||
    !IdentifierSchema.safeParse(value.applicationId).success || typeof value.keyId !== "string" ||
    !KEY_ID.test(value.keyId)) invalid("Invalid signed runtime provenance envelope.");
  validateRuntimeDescriptor(value.runtime);
  const runtime = value.runtime as RuntimeDescriptor;
  const signature = DetachedSignatureSchema.safeParse(value.signature);
  if (runtime.application.id !== value.applicationId || !signature.success || signature.data.keyId !== value.keyId) {
    invalid("Runtime provenance application UUID or signature keyId does not match its payload.");
  }
  const signatureBytes = Buffer.from(signature.data.signature, "base64url");
  if (signatureBytes.length !== 64 || signatureBytes.toString("base64url") !== signature.data.signature) invalid("Invalid runtime provenance signature encoding.");
  canonicalizeJson(value);
  return { schemaVersion: 1, applicationId: value.applicationId as string, runtime, keyId: value.keyId, signature: signature.data };
}

export async function readRuntimeProvenance(path: string): Promise<RuntimeProvenance> {
  let value: unknown;
  try { value = parseJsonUniqueKeys((await readRegularFile(path, 2 * 1024 * 1024)).toString("utf8")); }
  catch (error) {
    if (error instanceof CliError) throw error;
    return invalid("Signed runtime provenance file is not valid JSON.");
  }
  return parseRuntimeProvenance(value);
}

export async function signRuntimeProvenance(runtimePath: string, keyId: string, keyFile: string | undefined, outputPath: string): Promise<{ applicationId: string; fingerprint: string; keyId: string; path: string }> {
  if (!keyFile) throw new CliError("REQUIREMENT_MISSING", "OTA_BUILD_SIGNING_KEY_FILE must point to a protected Ed25519 PKCS8 private key file.", EXIT_CODES.requirement);
  if (!KEY_ID.test(keyId)) invalid("Invalid build signing key ID.");
  const runtime = await readValidatedRuntimeDescriptor(runtimePath);
  const applicationId = runtime.application.id;
  if (!IdentifierSchema.safeParse(applicationId).success) invalid("Runtime application.id must be the internal application UUID.");
  const payload = { schemaVersion: 1 as const, applicationId, runtime, keyId };
  const pem = await readRegularFile(keyFile, 16 * 1024, true);
  let signed: RuntimeProvenance;
  try {
    const text = pem.toString("utf8");
    if (!/^-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----\r?\n?$/.test(text)) invalid("Signing requires exactly one unencrypted PKCS8 Ed25519 private key.");
    const privateKey = createPrivateKey(pem);
    const signature = signPayload(payload, keyId, privateKey);
    if (!verifyPayload(payload, signature, new Map([[keyId, createPublicKey(privateKey)]]))) invalid("Runtime provenance signature self-check failed.");
    signed = parseRuntimeProvenance({ ...payload, signature });
  } catch (error) {
    if (error instanceof CliError) throw error;
    return invalid("Build provenance could not be signed with the provided Ed25519 key.");
  } finally {
    pem.fill(0);
  }
  try { await writeFile(outputPath, JSON.stringify(signed, null, 2) + "\n", { flag: "wx", mode: 0o600 }); }
  catch { return invalid("Could not create signed runtime envelope; output must not already exist."); }
  return { applicationId, fingerprint: runtime.fingerprint, keyId, path: outputPath };
}

export async function buildLocalOta(projectRoot: string, targetRuntimePath: string, outputDirectory: string, bunVersion?: string) {
  if (!bunVersion) throw new CliError("REQUIREMENT_MISSING", "NitroUI OTA builds require Bun; run the CLI with bun.", EXIT_CODES.requirement);
  const target = await readValidatedRuntimeDescriptor(targetRuntimePath);
  try {
    const result = await buildNitroBundle({
      mode: "ota", projectRoot, targetRuntimePath, outputDirectory,
      runtime: {
        applicationId: target.application.id, bundleIdentifier: target.application.bundleIdentifier,
        platform: target.platform.os, architectures: target.platform.architectures, minimumOsVersion: target.platform.minimumOsVersion,
      },
      reactCompiler: target.runtime.build.reactCompiler,
    });
    assertRuntimeCompatible(target, result.runtimeDescriptor);
    return { bundlePath: result.bundlePath, bundleSha256: result.bundleSha256, bundleSize: result.bundleSize, runtimePath: result.runtimePath, fingerprintPath: result.fingerprintPath, fingerprint: result.runtimeDescriptor.fingerprint };
  } catch {
    return invalid("NitroUI OTA build failed or is incompatible with the target native runtime. Check the project toolchain, target runtime and native configuration.");
  }
}

export function artifactForBytes(bytes: Uint8Array, kind: string, contentType: string): Artifact {
  const digest = hashBytes(bytes);
  const result = ArtifactSchema.safeParse({
    artifactId: `sha256:${digest.sha256}`, kind, sha256: digest.sha256, size: digest.size, contentType,
    path: `sha256/${digest.sha256.slice(0, 2)}/${digest.sha256}`,
  });
  if (!result.success || digest.size > MAX_ARTIFACT_BYTES || /[\x00-\x1f\x7f]/.test(contentType)) invalid("Invalid artifact kind, content type or size.");
  return result.data;
}

/** Pack the adapter's HBC output into a new local content-addressed release directory. */
export async function prepareLocalRelease(buildDirectory: string, releaseDirectory: string) {
  const runtime = await readValidatedRuntimeDescriptor(join(buildDirectory, "runtime.json"));
  const sidecar = (await readRegularFile(join(buildDirectory, "runtime.fingerprint"), 1024)).toString("utf8").trim();
  if (sidecar !== runtime.fingerprint) invalid("Runtime fingerprint sidecar does not match runtime.json.");
  const bundle = await readRegularFile(join(buildDirectory, "main.hbc"), MAX_ARTIFACT_BYTES);
  let version: number;
  try { version = readHbcHeader(bundle).version; }
  catch { return invalid("Build output is not Hermes bytecode."); }
  if (version !== runtime.runtime.hermes.bytecodeVersion) invalid("Hermes bytecode version does not match runtime.json.");
  const artifact = artifactForBytes(bundle, "bundle", "application/vnd.hermes.bytecode");
  try {
    await mkdir(releaseDirectory, { mode: 0o700 });
    const path = join(releaseDirectory, artifact.path);
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    await writeFile(path, bundle, { flag: "wx", mode: 0o600 });
    return { directory: releaseDirectory, artifact, fingerprint: runtime.fingerprint };
  } catch { return invalid("Could not prepare local release; use a new output directory with an existing parent."); }
}
