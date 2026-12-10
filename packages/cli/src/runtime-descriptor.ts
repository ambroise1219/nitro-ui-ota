import { canonicalizeJson, hashBytes } from "@ota/security";
import {
  runtimeFingerprintPayload,
  validateRuntimeDescriptor as validateNitroRuntimeDescriptor,
  type RuntimeDescriptor,
} from "@ota/nitroui-adapter";
import { readFile } from "node:fs/promises";
import { CliError, EXIT_CODES } from "./errors.js";
import { parseJsonUniqueKeys } from "./json.js";

export interface RuntimeInspection {
  path: string;
  applicationId: string;
  bundleIdentifier: string;
  platform: "ios" | "android";
  architectures: string[];
  minimumOsVersion: string;
  frameworkId: string;
  runtimeFingerprint: string;
  computedFingerprint: string;
  nativeVersion: string;
  nativeBuild: string;
  signingProfile: "development" | "production";
}

function invalid(message: string, details?: Record<string, unknown>): never {
  throw new CliError("RUNTIME_DESCRIPTOR_INVALID", message, EXIT_CODES.validation, details);
}

export function validateRuntimeDescriptor(value: unknown): Omit<RuntimeInspection, "path"> {
  let descriptor: RuntimeDescriptor;
  try {
    descriptor = validateNitroRuntimeDescriptor(value);
  } catch (error) {
    invalid(error instanceof Error ? error.message : "Runtime descriptor does not match the NitroUI runtime.json contract.");
  }

  let computedFingerprint: string;
  try {
    const digest = hashBytes(canonicalizeJson(runtimeFingerprintPayload(descriptor)));
    computedFingerprint = `sha256:${digest.sha256}`;
  } catch {
    invalid("Runtime descriptor cannot be canonicalized using the shared OTA security contract.");
  }

  if (descriptor.fingerprint !== computedFingerprint) {
    invalid("Runtime fingerprint does not match the NitroUI canonical runtime descriptor.", {
      expected: computedFingerprint,
      actual: descriptor.fingerprint,
    });
  }

  return {
    applicationId: descriptor.application.id,
    bundleIdentifier: descriptor.application.bundleIdentifier,
    platform: descriptor.platform.os,
    architectures: descriptor.platform.architectures,
    minimumOsVersion: descriptor.platform.minimumOsVersion,
    frameworkId: descriptor.runtime.hermes.frameworkId,
    runtimeFingerprint: descriptor.fingerprint,
    computedFingerprint,
    nativeVersion: descriptor.nativeBuild.version,
    nativeBuild: descriptor.nativeBuild.build,
    signingProfile: descriptor.nativeBuild.signing.profile,
  };
}

export async function readValidatedRuntimeDescriptor(path: string): Promise<RuntimeDescriptor> {
  let parsed: unknown;
  try {
    parsed = parseJsonUniqueKeys(await readFile(path, "utf8"));
  } catch (error) {
    if (error instanceof SyntaxError) invalid(`Runtime descriptor is not valid JSON: ${path}`);
    throw new CliError("RUNTIME_DESCRIPTOR_INVALID", `Runtime descriptor could not be read: ${path}`, EXIT_CODES.validation);
  }
  validateRuntimeDescriptor(parsed);
  return parsed as RuntimeDescriptor;
}

export async function inspectRuntimeDescriptor(path: string): Promise<RuntimeInspection> {
  const descriptor = await readValidatedRuntimeDescriptor(path);
  return { path, ...validateRuntimeDescriptor(descriptor) };
}
