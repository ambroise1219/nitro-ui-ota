import { hashBytes, canonicalizeJson, signPayload, type PrivateSigningKey } from "@ota/security";
import type { DetachedSignature, Platform } from "@ota/protocol";
import { runtimeFingerprintPayload, validateRuntimeDescriptor } from "@ota/nitroui-adapter/runtime-descriptor";
import type { ArtifactStore } from "@ota/storage";
import type { SignedArtifactDownloads } from "./artifact-downloads.js";

export interface SigningKeyProvider {
  getActiveKeyId(): Promise<string>;
  getPrivateKey(keyId: string): Promise<PrivateSigningKey | null>;
}

export interface ReleaseSigner {
  getActiveKeyId(): Promise<string>;
  /** Signs RFC 8785 canonical JSON bytes with Ed25519; the payload excludes its signature field. */
  sign(payload: Readonly<Record<string, unknown>>, keyId: string): Promise<DetachedSignature>;
}

export interface ArtifactStorage {
  /** Returns a short-lived URL for an immutable, content-addressed storage key. */
  createDownloadUrl(
    artifact: { storageKey: string; sha256: string; size: number },
    expiresInSeconds: number,
  ): Promise<{ url: string; expiresAt: string }>;
}

export class Ed25519ReleaseSigner implements ReleaseSigner {
  constructor(private readonly keyProvider: SigningKeyProvider) {}

  getActiveKeyId(): Promise<string> {
    return this.keyProvider.getActiveKeyId();
  }

  async sign(payload: Readonly<Record<string, unknown>>, keyId: string): Promise<DetachedSignature> {
    const privateKey = await this.keyProvider.getPrivateKey(keyId);
    if (!privateKey) throw new Error(`No private signing key is available for key ID ${keyId}`);
    return signPayload(payload, keyId, privateKey);
  }
}

/** Compute the protocol runtime fingerprint after the caller has verified descriptor provenance. */
export function computeRuntimeDescriptorFingerprint(descriptor: Readonly<Record<string, unknown>>): `sha256:${string}` {
  const runtime = validateRuntimeDescriptor(descriptor);
  const digest = hashBytes(canonicalizeJson(runtimeFingerprintPayload(runtime)));
  return `sha256:${digest.sha256}`;
}

export interface VerifiedRuntimeDescriptor {
  schemaVersion: 1;
  applicationId: string;
  platform: Platform;
  fingerprint: `sha256:${string}`;
  bundleFormat: string;
  frameworkId: `sha256:${string}`;
  descriptor: Record<string, unknown>;
}

export interface RuntimeDescriptorVerifier {
  /** Verifies trusted build provenance and recomputes the SHA-256 fingerprint from canonical descriptor bytes. */
  verifyAndFingerprint(descriptor: Readonly<Record<string, unknown>>): Promise<VerifiedRuntimeDescriptor>;
}

export interface UpdateDeliveryDependencies {
  signer?: ReleaseSigner;
  artifactStorage?: ArtifactStorage;
  artifactStore?: ArtifactStore;
  artifactDownloads?: SignedArtifactDownloads;
  runtimeDescriptorVerifier?: RuntimeDescriptorVerifier;
}
