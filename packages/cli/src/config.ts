import { access, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { CliError, EXIT_CODES, isRecord } from "./errors.js";
import { importPublicKey } from "@ota/security";
import { parseJsonUniqueKeys } from "./json.js";

export type Platform = "ios" | "android";

export interface CliConfig {
  version: 1;
  defaults?: { app?: string; platform?: Platform; environment?: string; channel?: string };
  runtime?: { descriptor?: string };
  release?: { directory?: string; publicKeys?: Record<string, string> };
}

export interface LoadedConfig {
  path: string;
  directory: string;
  config: CliConfig;
}

const SECRET_KEY = /(token|secret|password|private.?key|credential|authorization|api.?key)/i;

function invalid(message: string): never {
  throw new CliError("CONFIG_INVALID", message, EXIT_CODES.config);
}

function assertAllowedKeys(value: Record<string, unknown>, allowed: string[], label: string): void {
  for (const key of Object.keys(value)) {
    if (SECRET_KEY.test(key)) invalid(`${label} must not contain secrets (found a sensitive field name).`);
    if (!allowed.includes(key)) invalid(`${label} contains an unsupported field: ${key}.`);
  }
}

function optionalString(value: unknown, label: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.trim().length === 0) invalid(`${label} must be a non-empty string.`);
  if (/-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/.test(value)) invalid(`${label} must not contain private keys.`);
  return value.trim();
}

export function validateConfig(value: unknown): CliConfig {
  if (!isRecord(value)) invalid("Configuration must be a JSON object.");
  assertAllowedKeys(value, ["$schema", "version", "defaults", "runtime", "release"], "Configuration");
  if (value.$schema !== undefined) optionalString(value.$schema, "$schema");
  if (value.version !== 1) invalid("Configuration version must be 1.");

  let defaults: CliConfig["defaults"];
  if (value.defaults !== undefined) {
    if (!isRecord(value.defaults)) invalid("defaults must be an object.");
    assertAllowedKeys(value.defaults, ["app", "platform", "environment", "channel"], "defaults");
    const platform = value.defaults.platform;
    if (platform !== undefined && platform !== "ios" && platform !== "android") invalid("defaults.platform must be ios or android.");
    defaults = {
      app: optionalString(value.defaults.app, "defaults.app"),
      platform: platform as Platform | undefined,
      environment: optionalString(value.defaults.environment, "defaults.environment"),
      channel: optionalString(value.defaults.channel, "defaults.channel"),
    };
  }

  let runtime: CliConfig["runtime"];
  if (value.runtime !== undefined) {
    if (!isRecord(value.runtime)) invalid("runtime must be an object.");
    assertAllowedKeys(value.runtime, ["descriptor"], "runtime");
    runtime = { descriptor: optionalString(value.runtime.descriptor, "runtime.descriptor") };
  }

  let release: CliConfig["release"];
  if (value.release !== undefined) {
    if (!isRecord(value.release)) invalid("release must be an object.");
    assertAllowedKeys(value.release, ["directory", "publicKeys"], "release");
    let publicKeys: Record<string, string> | undefined;
    if (value.release.publicKeys !== undefined) {
      if (!isRecord(value.release.publicKeys)) invalid("release.publicKeys must be an object mapping key IDs to Ed25519 SPKI public PEM keys.");
      publicKeys = {};
      for (const [keyId, pemValue] of Object.entries(value.release.publicKeys)) {
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(keyId)) invalid(`release.publicKeys contains an invalid key ID: ${keyId}.`);
        if (typeof pemValue !== "string" || !/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/.test(pemValue.trim())) {
          invalid(`release.publicKeys.${keyId} must contain an Ed25519 SPKI public key PEM.`);
        }
        try { importPublicKey(pemValue.trim()); }
        catch { invalid(`release.publicKeys.${keyId} must contain a valid Ed25519 SPKI public key PEM.`); }
        publicKeys[keyId] = pemValue.trim();
      }
    }
    release = {
      directory: optionalString(value.release.directory, "release.directory"),
      publicKeys,
    };
  }

  return { version: 1, defaults, runtime, release };
}

export async function loadConfig(configArgument: string | undefined, cwd: string): Promise<LoadedConfig | null> {
  const path = resolve(cwd, configArgument ?? "ota.config.json");
  try {
    await access(path);
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error ? error.code : undefined;
    if (configArgument === undefined && code === "ENOENT") return null;
    const message = code === "ENOENT" ? `Configuration file was not found: ${path}` : `Configuration file could not be accessed: ${path}`;
    throw new CliError("CONFIG_INVALID", message, EXIT_CODES.config);
  }

  let parsed: unknown;
  try {
    parsed = parseJsonUniqueKeys(await readFile(path, "utf8"));
  } catch (error) {
    const reason = error instanceof SyntaxError ? "invalid JSON" : "could not be read";
    throw new CliError("CONFIG_INVALID", `Configuration file ${reason}: ${path}`, EXIT_CODES.config);
  }
  return { path, directory: dirname(path), config: validateConfig(parsed) };
}

export function resolveConfigPath(config: LoadedConfig | null, cwd: string, value: string): string {
  return resolve(config?.directory ?? cwd, value);
}
