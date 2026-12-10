import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { AppleAppAttestVerifier, GooglePlayIntegrityVerifier } from "@ota/attestation";
import { describe, expect, test } from "bun:test";
import type { Pool } from "pg";
import { computeUpdateCheckRequestHash, createAppleAssertionClientData, hashAttestationNonce, toPlayIntegrityRequestHash,
  type ClientAttestationVerificationInput } from "../src/attestation.js";
import { NativeAttestationProvider, createNativeAttestationDependencies, type NativeAttestationIdentity } from "../src/attestation-provider.js";
import type { UpdateCheckRequest } from "@ota/protocol";

const sha256 = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest();
const nonce = Buffer.alloc(32, 7).toString("base64url");
const otherNonce = Buffer.alloc(32, 8).toString("base64url");
const ios = { platform: "ios", applicationIdentifier: "com.example.myapp", teamId: "1234567890", appAttestEnvironment: "production" } as const;
const android = { platform: "android", applicationIdentifier: "com.example.myapp", signingCertificateSha256: "ab".repeat(32) } as const;
const publicId = "app_pub_example";
const installationId = "installation-0123456789";
const identities = { async resolve(id: string, platform: string): Promise<NativeAttestationIdentity | null> {
  return id === publicId ? platform === "ios" ? ios : platform === "android" ? android : null : null;
} };
const request = { applicationPublicId: publicId, installationId, platform: "ios", environment: "production", channel: "stable",
  bundleFormat: "hermes-hbc-v1", runtimeFingerprint: `sha256:${"aa".repeat(32)}`, capabilities: ["z", "a"] } as UpdateCheckRequest;
const requestHash = computeUpdateCheckRequestHash(request, nonce);

// Minimal CBOR encoding for exactly the two fields in a native assertion; independent of package decoder.
function bytes(value: Buffer): Buffer {
  if (value.length >= 256) throw new Error("fixture exceeds one-byte length");
  return Buffer.concat([Buffer.from(value.length < 24 ? [0x40 + value.length] : [0x58, value.length]), value]);
}
function text(value: string): Buffer {
  const body = Buffer.from(value); return Buffer.concat([Buffer.from([0x60 + body.length]), body]);
}
function appleProof(counter = 2) {
  const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = keys.publicKey.export({ format: "jwk" });
  const keyId = sha256(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")])).toString("base64");
  const authenticator = Buffer.alloc(37);
  sha256(`${ios.teamId}.${ios.applicationIdentifier}`).copy(authenticator);
  authenticator.writeUInt32BE(counter, 33);
  const clientData = Buffer.from(JSON.stringify({ challenge: nonce, requestHash }));
  const signature = sign("sha256", sha256(Buffer.concat([authenticator, sha256(clientData)])), keys.privateKey);
  const token = Buffer.concat([Buffer.from([0xa2]), text("signature"), bytes(signature), text("authenticatorData"), bytes(authenticator)]).toString("base64");
  const input: ClientAttestationVerificationInput = { provider: "apple-app-attest", version: 1, token, nonce, requestHash,
    applicationPublicId: publicId, platform: "ios", installationId, keyId,
    publicKey: keys.publicKey.export({ type: "spki", format: "der" }), previousCounter: 1,
    expectedApplicationIdentifier: ios.applicationIdentifier, expectedTeamId: ios.teamId, expectedAppAttestEnvironment: "production" };
  return input;
}

describe("native attestation provider", () => {
  test("canonical digest binds request, installation and nonce; rejects aliases", () => {
    expect(hashAttestationNonce(nonce)).toEqual(sha256(Buffer.alloc(32, 7)));
    expect(() => hashAttestationNonce(`${"A".repeat(42)}B`)).toThrow();
    expect(computeUpdateCheckRequestHash({ ...request, capabilities: ["a", "z"] }, nonce)).toBe(requestHash);
    expect(computeUpdateCheckRequestHash({ ...request, installationId: "another-installation" }, nonce)).not.toBe(requestHash);
    expect(computeUpdateCheckRequestHash(request, otherNonce)).not.toBe(requestHash);
    expect(createAppleAssertionClientData(nonce, requestHash).toString()).toBe(JSON.stringify({ challenge: nonce, requestHash }));
    expect(toPlayIntegrityRequestHash(requestHash)).toBe(Buffer.from(requestHash, "hex").toString("base64url"));
  });

  test("verifies real P-256 assertion with persisted DER key; rejects changed request, challenge, counter and identity", async () => {
    const provider = new NativeAttestationProvider({ identities });
    const input = appleProof();
    expect(await provider.verify(input)).toMatchObject({ assertionCounter: 2, keyId: input.keyId, teamId: ios.teamId, requestHash });
    for (const changed of [
      { requestHash: computeUpdateCheckRequestHash({ ...request, channel: "other" }, nonce) },
      { nonce: otherNonce }, { previousCounter: 2 }, { expectedTeamId: "ZZZZZZZZZZ" },
      { expectedAppAttestEnvironment: "development" as const }, { applicationPublicId: "other" },
      { publicKey: Buffer.concat([Buffer.from(input.publicKey!), Buffer.from([0])]) },
      { token: "not-valid-base64" }, { keyId: undefined },
    ]) await expect(provider.verify({ ...input, ...changed })).rejects.toThrow();
  });

  test("official Apple enrollment chain verifies in package; adapter rejects its unrelated challenge", async () => {
    const fixture = JSON.parse(readFileSync(new URL("../../../packages/attestation/test/fixtures/apple-app-attest-official.json", import.meta.url), "utf8"));
    const clock = () => new Date(fixture.validAt);
    const enrolled = new AppleAppAttestVerifier({ environment: "production", clock }).enroll({ keyId: fixture.keyId,
      attestationObject: fixture.attestationObjectBase64, challenge: fixture.challenge, expectedAppId: fixture.expectedAppId });
    expect(enrolled.counter).toBe(0);
    expect(enrolled.receipt!.length).toBeGreaterThan(0);
    const provider = new NativeAttestationProvider({ identities, clock });
    const input = { provider: "apple-app-attest" as const, version: 1 as const, platform: "ios" as const,
      keyId: fixture.keyId, attestationObject: fixture.attestationObjectBase64, nonce, applicationPublicId: publicId, installationId };
    await expect(provider.verifyRegistration(input)).rejects.toThrow(/nonce/i);
    await expect(provider.verifyRegistration({ ...input, applicationPublicId: "unknown" })).rejects.toThrow();
  });

  test("Google claims checked against server configuration and canonical request; no fallback", async () => {
    const now = new Date("2026-12-10T20:00:00Z");
    const hash = computeUpdateCheckRequestHash({ ...request, platform: "android" }, nonce);
    const input = { provider: "google-play-integrity" as const, version: 1 as const, platform: "android" as const,
      token: "opaque-token", nonce, requestHash: hash, applicationPublicId: publicId, installationId };
    const claims = { requestDetails: { requestPackageName: android.applicationIdentifier, requestHash: toPlayIntegrityRequestHash(hash), timestampMillis: String(now.getTime()) },
      appIntegrity: { packageName: android.applicationIdentifier, appRecognitionVerdict: "PLAY_RECOGNIZED", certificateSha256Digest: [toPlayIntegrityRequestHash(android.signingCertificateSha256)] } };
    let decoded: unknown = claims;
    const calls: string[][] = [];
    const googleVerifier = new GooglePlayIntegrityVerifier({ decoder: { async decode(token, name) { calls.push([token, name]); return decoded; } } });
    const provider = new NativeAttestationProvider({ identities, googleVerifier, clock: () => now });
    expect(await provider.verify(input)).toMatchObject({ applicationIdentifier: android.applicationIdentifier, signingCertificateSha256: android.signingCertificateSha256, requestHash: hash });
    expect(calls).toEqual([[input.token, android.applicationIdentifier]]);
    await expect(provider.verify({ ...input, requestHash: "cc".repeat(32) })).rejects.toThrow();
    for (const bad of [
      { ...claims, requestDetails: { ...claims.requestDetails, requestPackageName: "com.other.app" } },
      { ...claims, requestDetails: { ...claims.requestDetails, timestampMillis: String(now.getTime() - 300000) } },
      { ...claims, appIntegrity: { ...claims.appIntegrity, appRecognitionVerdict: "UNRECOGNIZED_VERSION" } },
      { ...claims, appIntegrity: { ...claims.appIntegrity, certificateSha256Digest: [toPlayIntegrityRequestHash("cd".repeat(32))] } },
    ]) { decoded = bad; await expect(provider.verify(input)).rejects.toThrow(); }
    await expect(new NativeAttestationProvider({ identities }).verify(input)).rejects.toThrow();
    await expect(provider.verify({ ...input, applicationPublicId: "unknown" })).rejects.toThrow();
  });

  test("production wiring selects real providers and keeps OAuth injectable", async () => {
    const hash = computeUpdateCheckRequestHash({ ...request, platform: "android" }, nonce);
    const statements: string[] = [];
    const pool = { async query(sql: string) { statements.push(sql); return { rows: [{ organization_id: "org", application_id: "app" }] }; },
      async connect() { return { async query(sql: string) { statements.push(sql); return { rows: sql.includes("FROM app_platforms") ? [{ application_identifier: android.applicationIdentifier, attestation_config: { signingCertificateSha256: android.signingCertificateSha256 } }] : [] }; }, release() {} }; } } as unknown as Pool;
    let oauthCalls = 0;
    const wired = createNativeAttestationDependencies({ pool, env: { OTA_GOOGLE_PLAY_INTEGRITY_ENABLED: "true" },
      googleOAuthClient: { async getAccessToken() { oauthCalls++; return "mock-access"; } },
      googleTransport: { async decodeIntegrityToken(req) {
        expect(req).toEqual({ packageName: android.applicationIdentifier, integrityToken: "opaque", accessToken: "mock-access" });
        return { requestDetails: { requestPackageName: android.applicationIdentifier, requestHash: toPlayIntegrityRequestHash(hash), timestampMillis: String(Date.now()) },
          appIntegrity: { packageName: android.applicationIdentifier, appRecognitionVerdict: "PLAY_RECOGNIZED", certificateSha256Digest: [toPlayIntegrityRequestHash(android.signingCertificateSha256)] } };
      } } });
    expect(wired.clientAttestationVerifier).toBeInstanceOf(NativeAttestationProvider);
    expect(wired.clientAttestationRegistrationVerifier).toBeInstanceOf(NativeAttestationProvider);
    expect(await wired.clientAttestationVerifier.verify({ provider: "google-play-integrity", version: 1, platform: "android", token: "opaque", nonce, requestHash: hash, applicationPublicId: publicId, installationId })).toMatchObject({ requestHash: hash });
    expect(oauthCalls).toBe(1);
    expect(statements.some(sql => sql.includes("app.organization_id"))).toBe(true);
    expect(() => createNativeAttestationDependencies({ pool, env: { OTA_GOOGLE_PLAY_INTEGRITY_ENABLED: "invalid" } })).toThrow();
  });
});
