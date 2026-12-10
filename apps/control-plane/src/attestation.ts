import { createHash } from "node:crypto";
import {
  serializeClientEventsForAttestation,
  serializeUpdateCheckRequestForAttestation,
  type ClientEventsBatchRequest,
  type Platform,
  type UpdateCheckRequest,
} from "@ota/protocol";

export type ClientAttestationProvider = "apple-app-attest" | "google-play-integrity";

export interface ClientAttestationVerificationInput {
  provider: ClientAttestationProvider;
  version: 1;
  token: string;
  nonce: string;
  requestHash: string;
  applicationPublicId: string;
  platform: Platform;
  installationId: string;
  keyId?: string;
  publicKey?: Uint8Array;
  receipt?: Uint8Array;
  riskMetadata?: Readonly<Record<string, unknown>>;
  previousCounter?: number;
  expectedApplicationIdentifier?: string;
  expectedTeamId?: string;
  expectedAppAttestEnvironment?: "development" | "production";
}

export interface VerifiedClientAttestation {
  applicationIdentifier: string;
  platform: Platform;
  installationId: string;
  requestHash: string;
  teamId?: string;
  appAttestEnvironment?: "development" | "production";
  attestationKeyId?: string;
  keyId?: string;
  signingCertificateSha256?: string;
  assertionCounter?: number;
}

export interface ClientAttestationVerifier {
  /**
   * Verifies provider signatures and app identity, binds the assertion to nonce + requestHash,
   * and enforces provider replay/counter rules before returning verified identity claims.
   */
  verify(input: ClientAttestationVerificationInput): Promise<VerifiedClientAttestation>;
}

export interface ClientAttestationRegistrationVerificationInput {
  provider: "apple-app-attest";
  version: 1;
  keyId: string;
  attestationObject: string;
  nonce: string;
  applicationPublicId: string;
  platform: "ios";
  installationId: string;
}

export interface VerifiedClientAttestationRegistration {
  keyId: string;
  applicationIdentifier: string;
  platform: "ios";
  installationId: string;
  teamId: string;
  appAttestEnvironment: "development" | "production";
  /** DER SubjectPublicKeyInfo bytes extracted from the verified Apple attestation object. */
  publicKey: Uint8Array;
  /** Opaque Apple receipt retained for later server-side fraud-risk assessment. */
  receipt: Uint8Array;
  riskMetadata: Readonly<Record<string, unknown>>;
  initialCounter: 0;
}

export interface ClientAttestationRegistrationVerifier {
  /** Verifies the Apple certificate chain, challenge, RP ID, key ID, environment and initial counter. */
  verifyRegistration(input: ClientAttestationRegistrationVerificationInput): Promise<VerifiedClientAttestationRegistration>;
}

export function computeUpdateCheckRequestHash(input: UpdateCheckRequest, nonce: string): string {
  return createHash("sha256").update(serializeUpdateCheckRequestForAttestation(input, nonce), "utf8").digest("hex");
}

export function computeClientEventsRequestHash(input: ClientEventsBatchRequest, nonce: string): string {
  return createHash("sha256").update(serializeClientEventsForAttestation(input, nonce), "utf8").digest("hex");
}

export function hashAttestationNonce(nonce: string): Buffer {
  return createHash("sha256").update(Buffer.from(nonce, "base64url")).digest();
}
