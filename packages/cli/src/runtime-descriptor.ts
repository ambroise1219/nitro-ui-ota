import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { CliError, EXIT_CODES, isRecord } from "./errors.js";
import { parseJsonUniqueKeys } from "./json.js";

export interface RuntimeInspection {
  path: string;
  applicationId: string;
  platform: "ios" | "android";
  architecture: string;
  frameworkId: string;
  runtimeFingerprint: string;
  computedFingerprint: string;
  nativeVersion?: string;
  nativeBuild?: string;
}

function invalid(message: string, details?: Record<string, unknown>): never {
  throw new CliError("RUNTIME_DESCRIPTOR_INVALID", message, EXIT_CODES.validation, details);
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) invalid(`${label} must be a non-empty string.`);
  return value;
}

function requiredHash(value: unknown, label: string): string {
  const hash = requiredString(value, label);
  if (!/^sha256:[a-f0-9]{64}$/i.test(hash)) invalid(`${label} must use the sha256:<64 hex characters> format.`);
  return hash.toLowerCase();
}

function assertStringMap(value: unknown, label: string): void {
  if (!isRecord(value)) invalid(`${label} must be an object.`);
  for (const [key, item] of Object.entries(value)) {
    if (!key || typeof item !== "string" || item.trim().length === 0) invalid(`${label} must contain non-empty string values.`);
  }
}

export function canonicalize(value: unknown): string {
  const ancestors = new WeakSet<object>();
  const assertUnicode = (text: string): void => {
    for (let index = 0; index < text.length; index += 1) {
      const code = text.charCodeAt(index);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = text.charCodeAt(index + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) invalid("Runtime descriptor contains a lone UTF-16 surrogate; JCS requires valid Unicode strings.");
        index += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        invalid("Runtime descriptor contains a lone UTF-16 surrogate; JCS requires valid Unicode strings.");
      }
    }
  };

  const encode = (item: unknown): string => {
    if (item === null || typeof item === "boolean") return JSON.stringify(item) ?? invalid("Runtime descriptor contains a non-JSON value.");
    if (typeof item === "string") {
      assertUnicode(item);
      return JSON.stringify(item);
    }
    if (typeof item === "number") {
      if (!Number.isFinite(item)) invalid("Runtime descriptor contains a non-finite number.");
      return JSON.stringify(item) ?? invalid("Runtime descriptor contains a non-JSON number.");
    }
    if (Array.isArray(item)) {
      if (ancestors.has(item)) invalid("Runtime descriptor contains a circular value.");
      if (Reflect.ownKeys(item).length !== item.length + 1 || Object.keys(item).length !== item.length || Array.from({ length: item.length }, (_, index) => Object.hasOwn(item, index)).some((exists) => !exists)) invalid("Runtime descriptor contains a non-JSON array value.");
      ancestors.add(item);
      const result = `[${item.map(encode).join(",")}]`;
      ancestors.delete(item);
      return result;
    }
    if (isRecord(item)) {
      if (ancestors.has(item)) invalid("Runtime descriptor contains a circular value.");
      const prototype = Object.getPrototypeOf(item);
      if ((prototype !== Object.prototype && prototype !== null) || Object.getOwnPropertySymbols(item).length > 0) invalid("Runtime descriptor contains a non-JSON object value.");
      ancestors.add(item);
      const keys = Object.keys(item);
      if (Reflect.ownKeys(item).length !== keys.length) invalid("Runtime descriptor contains non-enumerable or symbol properties.");
      for (const key of keys) {
        assertUnicode(key);
        if (!Object.hasOwn(Object.getOwnPropertyDescriptor(item, key) ?? {}, "value")) invalid("Runtime descriptor contains an accessor property.");
      }
      const entries = keys.sort().map((key) => `${JSON.stringify(key)}:${encode(item[key])}`);
      ancestors.delete(item);
      return `{${entries.join(",")}}`;
    }
    invalid("Runtime descriptor contains a value that cannot be canonicalized.");
  };

  return encode(value);
}

export function fingerprintRuntime(runtime: Record<string, unknown>): string {
  const digest = createHash("sha256").update(canonicalize(runtime), "utf8").digest("hex");
  return `sha256:${digest}`;
}

export function validateRuntimeDescriptor(value: unknown): Omit<RuntimeInspection, "path"> {
  if (!isRecord(value)) invalid("Runtime descriptor must be a JSON object.");
  if (value.schemaVersion !== 1) invalid("Runtime descriptor schemaVersion must be 1.");
  if (!isRecord(value.runtime)) invalid("Runtime descriptor must contain a runtime object.");
  const runtime = value.runtime;

  const applicationId = requiredString(runtime.applicationId, "runtime.applicationId");
  const platform = runtime.platform;
  if (platform !== "ios" && platform !== "android") invalid("runtime.platform must be ios or android.");
  const architecture = requiredString(runtime.architecture, "runtime.architecture");
  requiredString(runtime.minimumOsVersion, "runtime.minimumOsVersion");
  requiredString(runtime.buildConfiguration, "runtime.buildConfiguration");
  const frameworkId = requiredHash(runtime.frameworkId, "runtime.frameworkId");

  if (!isRecord(runtime.versions)) invalid("runtime.versions must be an object.");
  for (const field of ["nitroUi", "nitroCore", "react", "renderer", "navigation"]) {
    requiredString(runtime.versions[field], `runtime.versions.${field}`);
  }
  assertStringMap(runtime.versions.nativeModules, "runtime.versions.nativeModules");

  if (!isRecord(runtime.hermes)) invalid("runtime.hermes must be an object.");
  requiredString(runtime.hermes.version, "runtime.hermes.version");
  requiredHash(runtime.hermes.compilerHash, "runtime.hermes.compilerHash");
  requiredString(runtime.hermes.bytecodeVersion, "runtime.hermes.bytecodeVersion");
  if (!Array.isArray(runtime.hermes.flags) || runtime.hermes.flags.some((flag) => typeof flag !== "string")) invalid("runtime.hermes.flags must be an array of strings.");

  if (!isRecord(runtime.bundler)) invalid("runtime.bundler must be an object.");
  requiredHash(runtime.bundler.configHash, "runtime.bundler.configHash");
  requiredHash(runtime.bundler.lockfileHash, "runtime.bundler.lockfileHash");
  requiredHash(runtime.bundler.patchesHash, "runtime.bundler.patchesHash");
  if (!Array.isArray(runtime.bundler.plugins) || runtime.bundler.plugins.some((plugin) => typeof plugin !== "string")) invalid("runtime.bundler.plugins must be an array of strings.");

  if (!isRecord(runtime.assets)) invalid("runtime.assets must be an object.");
  const resolverVersion = runtime.assets.resolverVersion;
  if (!(typeof resolverVersion === "string" && resolverVersion.length > 0) &&
      !(typeof resolverVersion === "number" && Number.isInteger(resolverVersion) && resolverVersion > 0)) {
    invalid("runtime.assets.resolverVersion must be a non-empty string or positive integer.");
  }
  if (!Number.isInteger(runtime.manifestFormatVersion) || Number(runtime.manifestFormatVersion) < 1) invalid("runtime.manifestFormatVersion must be a positive integer.");

  const runtimeFingerprint = requiredHash(value.runtimeFingerprint, "runtimeFingerprint");
  const computedFingerprint = fingerprintRuntime(runtime);
  if (runtimeFingerprint !== computedFingerprint) {
    invalid("Runtime fingerprint does not match the canonical runtime descriptor.", { expected: computedFingerprint, actual: runtimeFingerprint });
  }

  const native = isRecord(value.native) ? value.native : undefined;
  return {
    applicationId,
    platform,
    architecture,
    frameworkId,
    runtimeFingerprint,
    computedFingerprint,
    nativeVersion: native ? requiredString(native.version, "native.version") : undefined,
    nativeBuild: native ? requiredString(native.build, "native.build") : undefined,
  };
}

export async function inspectRuntimeDescriptor(path: string): Promise<RuntimeInspection> {
  let parsed: unknown;
  try {
    parsed = parseJsonUniqueKeys(await readFile(path, "utf8"));
  } catch (error) {
    if (error instanceof SyntaxError) invalid(`Runtime descriptor is not valid JSON: ${path}`);
    throw new CliError("RUNTIME_DESCRIPTOR_INVALID", `Runtime descriptor could not be read: ${path}`, EXIT_CODES.validation);
  }
  return { path, ...validateRuntimeDescriptor(parsed) };
}
