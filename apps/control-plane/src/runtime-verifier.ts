import { validateRuntimeDescriptor } from "@ota/nitroui-adapter/runtime-descriptor";
import { importPublicKey, verifyPayload, type PublicKeySet } from "@ota/security";
import { computeRuntimeDescriptorFingerprint, type RuntimeDescriptorVerifier, type VerifiedRuntimeDescriptor } from "./signing.js";

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const keyIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

/** Trust is explicitly scoped to the internal application ID, not to a caller-provided key. */
export function parseRuntimeTrust(value: unknown): ReadonlyMap<string, PublicKeySet> {
  if (!isRecord(value) || Object.keys(value).length === 0) throw new Error("Invalid runtime build trust configuration.");
  const trusted = new Map<string, PublicKeySet>();
  for (const [applicationId, keys] of Object.entries(value)) {
    if (!uuidPattern.test(applicationId) || applicationId.toLowerCase() !== applicationId || !isRecord(keys) || Object.keys(keys).length === 0) {
      throw new Error("Runtime build trust must be scoped to an application UUID.");
    }
    const publicKeys = new Map();
    for (const [keyId, pem] of Object.entries(keys)) {
      if (!keyIdPattern.test(keyId) || typeof pem !== "string") throw new Error("Invalid runtime build verification key.");
      publicKeys.set(keyId, importPublicKey(pem));
    }
    trusted.set(applicationId, publicKeys);
  }
  return trusted;
}

export class SignedNitroRuntimeVerifier implements RuntimeDescriptorVerifier {
  constructor(private readonly trustedBuildKeys: ReadonlyMap<string, PublicKeySet>) {}

  async verifyAndFingerprint(envelope: Readonly<Record<string, unknown>>): Promise<VerifiedRuntimeDescriptor> {
    if (!isRecord(envelope) || Reflect.ownKeys(envelope).length !== 5 ||
      !["schemaVersion", "applicationId", "runtime", "keyId", "signature"].every((key) => Object.hasOwn(envelope, key)) ||
      envelope.schemaVersion !== 1 || typeof envelope.applicationId !== "string" ||
      !uuidPattern.test(envelope.applicationId) || envelope.applicationId.toLowerCase() !== envelope.applicationId ||
      typeof envelope.keyId !== "string" || !keyIdPattern.test(envelope.keyId)) {
      throw new Error("Invalid signed runtime registration envelope.");
    }
    const { signature, ...payload } = envelope;
    const keys = this.trustedBuildKeys.get(envelope.applicationId);
    if (!keys || !verifyPayload(payload, signature, keys)) throw new Error("Untrusted runtime build signature.");

    const runtime = validateRuntimeDescriptor(envelope.runtime);
    if (runtime.application.id !== envelope.applicationId) throw new Error("Runtime application identity does not match its signed registration.");
    const descriptor = runtime as unknown as Record<string, unknown>;
    const fingerprint = computeRuntimeDescriptorFingerprint(descriptor);
    if (runtime.fingerprint !== fingerprint) throw new Error("Runtime fingerprint does not match canonical compatibility fields.");
    return {
      schemaVersion: 1,
      applicationId: envelope.applicationId,
      platform: runtime.platform.os,
      fingerprint,
      bundleFormat: runtime.runtime.bundleFormat,
      frameworkId: runtime.runtime.hermes.frameworkId as `sha256:${string}`,
      descriptor,
    };
  }
}
