import { describe, expect, it } from "bun:test";
import {
  AttestationChallengeResponseSchema,
  ClientAttestationSchema,
  ClientAttestationRegistrationRequestSchema,
  ClientAttestationRegistrationResponseSchema,
  ClientEventsBatchRequestSchema,
  ClientEventSchema,
  DeploymentEnvelopeSchema,
  ReleaseManifestSchema,
  UpdateCheckResponseSchema,
  UpdateCheckRequestSchema,
  serializeUpdateCheckRequestForAttestation,
  serializeClientEventsForAttestation,
  type ReleaseManifest,
} from "../src/index.js";

const fingerprint = `sha256:${"a".repeat(64)}`;

describe("OTA protocol v1", () => {
  it("accepts the documented release manifest shape", () => {
    const manifest: ReleaseManifest = {
      schemaVersion: 1,
      releaseId: "rel_01JABCDEF0123456789",
      application: { publicId: `app_pub_${"a".repeat(24)}`, platform: "ios" },
      runtime: { fingerprint, bundleFormat: "hermes-hbc-v1", frameworkId: fingerprint },
      artifacts: [
        {
          artifactId: `sha256:${"b".repeat(64)}`,
          kind: "bundle",
          sha256: "b".repeat(64),
          size: 351232,
          contentType: "application/vnd.hermes.bytecode",
          path: `sha256/bb/${"b".repeat(64)}`,
        },
      ],
      createdAt: "2026-12-10T12:00:00Z",
      source: { commit: "abc123", buildId: "build-42" },
      keyId: "release-key-2026-01",
    };

    expect(ReleaseManifestSchema.parse(manifest)).toEqual(manifest);
  });

  it("rejects deployment envelopes with an invalid lifetime", () => {
    const envelope = {
      schemaVersion: 1,
      deploymentId: "dep_01JABCDEF0123456789",
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "android",
      environment: "production",
      channel: "production",
      sequence: 42,
      releaseId: "rel_01JABCDEF0123456789",
      runtimeFingerprint: fingerprint,
      rollout: { id: "rollout_01JABCDEF0123456789", percentage: 10, paused: false },
      policy: { distributionProfile: "app-store-public", changeClass: "bug-fix" },
      issuedAt: "2026-12-10T12:05:00Z",
      expiresAt: "2026-12-10T12:00:00Z",
      keyId: "release-key-2026-01",
    };

    expect(DeploymentEnvelopeSchema.safeParse(envelope).success).toBe(false);
  });

  it("rejects unknown update-check properties and malformed fingerprints", () => {
    const request = {
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "android",
      environment: "production",
      channel: "production",
      runtimeFingerprint: "sha256:not-a-hash",
      bundleFormat: "hermes-hbc-v1",
      installationId: "installation-identifier-123",
      organizationId: "must-not-be-accepted",
    };

    expect(UpdateCheckRequestSchema.safeParse(request).success).toBe(false);
  });

  it("requires content-addressed artifact paths and unique manifest artifacts", () => {
    const artifactHash = "c".repeat(64);
    const artifact = {
      artifactId: `sha256:${artifactHash}`,
      kind: "bundle" as const,
      sha256: artifactHash,
      size: 128,
      contentType: "application/vnd.hermes.bytecode",
      path: `sha256/dd/${artifactHash}`,
    };
    const manifest = {
      schemaVersion: 1,
      releaseId: "rel_01JABCDEF0123456789",
      application: { publicId: `app_pub_${"a".repeat(24)}`, platform: "ios" as const },
      runtime: { fingerprint, bundleFormat: "hermes-hbc-v1", frameworkId: fingerprint },
      artifacts: [artifact],
      createdAt: "2026-12-10T12:00:00Z",
      source: { commit: "abc123", buildId: "build-42" },
      keyId: "release-key-2026-01",
    };

    expect(ReleaseManifestSchema.safeParse(manifest).success).toBe(false);
    expect(ReleaseManifestSchema.safeParse({ ...manifest, artifacts: [{ ...artifact, path: `sha256/cc/${artifactHash}` }] }).success).toBe(true);
    expect(ReleaseManifestSchema.safeParse({ ...manifest, artifacts: [{ ...artifact, path: `sha256/cc/${artifactHash}` }, { ...artifact, path: `sha256/cc/${artifactHash}` }] }).success).toBe(false);
  });

  it("checks cross-object consistency in signed update responses", () => {
    const publicId = `app_pub_${"a".repeat(24)}`;
    const releaseId = "rel_01JABCDEF0123456789";
    const signature = { algorithm: "Ed25519" as const, keyId: "key-1", signature: "A".repeat(86) };
    const artifactHash = "c".repeat(64);
    const artifactId = `sha256:${artifactHash}`;
    const issuedAt = "2026-12-10T12:00:00Z";
    const expiresAt = "2026-12-10T13:00:00Z";
    const response = {
      status: "update" as const,
      deployment: {
        schemaVersion: 1 as const,
        deploymentId: "dep_01JABCDEF0123456789",
        applicationPublicId: publicId,
        platform: "ios" as const,
        environment: "production",
        channel: "production",
        sequence: 1,
        releaseId,
        runtimeFingerprint: fingerprint,
        rollout: { id: "rollout_01JABCDEF0123456789", percentage: 100, paused: false },
        policy: { distributionProfile: "internal", changeClass: "bug-fix" },
        issuedAt,
        expiresAt,
        keyId: "key-1",
        signature,
      },
      release: {
        schemaVersion: 1 as const,
        releaseId,
        application: { publicId, platform: "ios" as const },
        runtime: { fingerprint, bundleFormat: "hermes-hbc-v1", frameworkId: fingerprint },
        artifacts: [{
          artifactId,
          kind: "bundle" as const,
          sha256: artifactHash,
          size: 128,
          contentType: "application/vnd.hermes.bytecode",
          path: `sha256/cc/${artifactHash}`,
        }],
        createdAt: issuedAt,
        source: { commit: "abc123", buildId: "build-42" },
        keyId: "key-1",
        signature,
      },
      artifacts: [{ artifactId, url: "https://cdn.example.invalid/bundle", expiresAt }],
    };

    expect(UpdateCheckResponseSchema.safeParse(response).success).toBe(true);
    expect(UpdateCheckResponseSchema.safeParse({ ...response, deployment: { ...response.deployment, releaseId: "rel_01JZZZZZZZZZZZZZZZ" } }).success).toBe(false);
    expect(UpdateCheckResponseSchema.safeParse({ ...response, artifacts: [] }).success).toBe(false);
    expect(UpdateCheckResponseSchema.safeParse({ ...response, release: { ...response.release, signature: { ...signature, keyId: "another-key" } } }).success).toBe(false);
  });

  it("allows update-check events without a deployment but requires IDs for lifecycle events", () => {
    const base = {
      eventId: "event-0001",
      installationId: "installation-identifier-123",
      runtimeFingerprint: fingerprint,
      occurredAt: "2026-12-10T12:00:00Z",
    };
    expect(ClientEventSchema.safeParse({ ...base, type: "update_check" }).success).toBe(true);
    expect(ClientEventSchema.safeParse({ ...base, type: "startup_confirmed" }).success).toBe(false);
    expect(ClientEventSchema.safeParse({
      ...base,
      type: "startup_confirmed",
      deploymentId: "dep_01JABCDEF0123456789",
      releaseId: "rel_01JABCDEF0123456789",
    }).success).toBe(true);
  });

  it("validates versioned one-time attestation proofs and challenge responses", () => {
    const challengeId = "7f3c7a36-9d57-4f2a-9a3a-5a6e9c2f4d11";
    const nonce = "A".repeat(43);
    expect(ClientAttestationSchema.safeParse({ schemaVersion: 1, provider: "apple-app-attest", challengeId, nonce, token: "provider-assertion", keyId: "app-attest-key-123456" }).success).toBe(true);
    expect(ClientAttestationSchema.safeParse({ schemaVersion: 1, provider: "google-play-integrity", challengeId, nonce, token: "play-integrity-token" }).success).toBe(true);
    expect(ClientAttestationSchema.safeParse({ schemaVersion: 1, provider: "apple-app-attest", challengeId, nonce, token: "provider-assertion" }).success).toBe(false);
    expect(ClientAttestationSchema.safeParse({ schemaVersion: 1, provider: "google-play-integrity", challengeId, nonce, token: "play-integrity-token", keyId: "app-attest-key-123456" }).success).toBe(false);
    expect(AttestationChallengeResponseSchema.safeParse({
      schemaVersion: 1,
      challengeId,
      nonce,
      expiresAt: "2026-12-10T12:05:00Z",
    }).success).toBe(true);
    const registration = {
      schemaVersion: 1,
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "ios",
      installationId: "installation-identifier-123",
      challengeId,
      nonce,
      keyId: "app-attest-key-123456",
      attestationObject: "YXR0ZXN0YXRpb24tb2JqZWN0",
    };
    expect(ClientAttestationRegistrationRequestSchema.safeParse(registration).success).toBe(true);
    expect(ClientAttestationRegistrationResponseSchema.safeParse({
      schemaVersion: 1,
      applicationPublicId: registration.applicationPublicId,
      platform: "ios",
      installationId: registration.installationId,
      keyId: registration.keyId,
      publicKeySha256: "a".repeat(64),
      registeredAt: "2026-12-10T12:00:00Z",
    }).success).toBe(true);
  });

  it("serializes the attested request with stable fields and sorted capabilities", () => {
    const request = UpdateCheckRequestSchema.parse({
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "ios",
      environment: "production",
      channel: "production",
      runtimeFingerprint: fingerprint,
      bundleFormat: "hermes-hbc-v1",
      installationId: "installation-identifier-123",
      capabilities: ["zstd", "delta", "compression"],
    });
    expect(JSON.parse(serializeUpdateCheckRequestForAttestation(request, "A".repeat(43)))).toEqual({
      applicationPublicId: request.applicationPublicId,
      bundleFormat: "hermes-hbc-v1",
      capabilities: ["compression", "delta", "zstd"],
      channel: "production",
      currentReleaseId: null,
      environment: "production",
      installationId: "installation-identifier-123",
      nativeBuild: null,
      nativeVersion: null,
      nonce: "A".repeat(43),
      platform: "ios",
      runtimeFingerprint: fingerprint,
    });
  });

  it("validates event deployment/release pairs and serializes batches deterministically", () => {
    const eventBatch = ClientEventsBatchRequestSchema.parse({
      schemaVersion: 1,
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "ios",
      installationId: "installation-identifier-123",
      events: [
        { eventId: "event-identifier-02", installationId: "installation-identifier-123", type: "startup_confirmed", occurredAt: "2026-12-10T12:00:00Z", deploymentId: "dep_abcdefgh", releaseId: "rel_abcdefgh", runtimeFingerprint: fingerprint },
        { eventId: "event-identifier-01", installationId: "installation-identifier-123", type: "update_check", occurredAt: "2026-12-10T12:01:00Z", runtimeFingerprint: fingerprint },
      ],
      attestation: { schemaVersion: 1, provider: "apple-app-attest", challengeId: "00000000-0000-4000-8000-000000000001", nonce: "A".repeat(43), token: "assertion", keyId: "app-attest-key-123456" },
    });
    const serialized = serializeClientEventsForAttestation(eventBatch, "A".repeat(43));
    expect(serialized.indexOf("event-identifier-01")).toBeLessThan(serialized.indexOf("event-identifier-02"));
    expect(serialized).toContain('"type":"startup_confirmed"');
    // detail is signed: changing it changes the attested payload.
    const withDetail = { ...eventBatch, events: eventBatch.events.map((event) => ({ ...event, detail: "Error: hash mismatch (download)" })) };
    expect(ClientEventsBatchRequestSchema.safeParse(withDetail).success).toBe(true);
    expect(serializeClientEventsForAttestation(withDetail, "A".repeat(43))).not.toBe(serialized);
    expect(serialized).toContain('"detail":null');
    for (const detail of ["", "x".repeat(501), "line\nbreak", "\u001b[31mred"]) {
      expect(ClientEventsBatchRequestSchema.safeParse({ ...eventBatch, events: eventBatch.events.map((event) => ({ ...event, detail })) }).success).toBe(false);
    }
    expect(ClientEventsBatchRequestSchema.safeParse({
      ...eventBatch,
      events: [{ eventId: "event-identifier-03", installationId: "installation-identifier-123", type: "startup_failed", occurredAt: "2026-12-10T12:00:00Z", runtimeFingerprint: fingerprint, deploymentId: "dep_abcdefgh" }],
    }).success).toBe(false);
    expect(ClientEventsBatchRequestSchema.safeParse({
      ...eventBatch,
      events: [{ ...eventBatch.events[0]!, installationId: "installation-another-identifier" }],
    }).success).toBe(false);
  });

  it("requires policy approval for public store profiles and blocks native changes", () => {
    const publicDeployment = {
      schemaVersion: 1 as const,
      deploymentId: "dep_01JABCDEF0123456789",
      applicationPublicId: `app_pub_${"a".repeat(24)}`,
      platform: "ios" as const,
      environment: "production",
      channel: "production",
      sequence: 1,
      releaseId: "rel_01JABCDEF0123456789",
      runtimeFingerprint: fingerprint,
      rollout: { id: "rollout_01JABCDEF0123456789", percentage: 100, paused: false },
      policy: { distributionProfile: "app-store-public" as const, changeClass: "bug-fix" as const },
      issuedAt: "2026-12-10T12:00:00Z",
      expiresAt: "2026-12-10T13:00:00Z",
      keyId: "key-1",
      signature: { algorithm: "Ed25519" as const, keyId: "key-1", signature: "A".repeat(86) },
    };
    const base = {
      status: "update" as const,
      deployment: publicDeployment,
      release: {
        schemaVersion: 1 as const,
        releaseId: publicDeployment.releaseId,
        application: { publicId: publicDeployment.applicationPublicId, platform: "ios" as const },
        runtime: { fingerprint, bundleFormat: "hermes-hbc-v1", frameworkId: fingerprint },
        artifacts: [{
          artifactId: `sha256:${"c".repeat(64)}`,
          kind: "bundle" as const,
          sha256: "c".repeat(64),
          size: 128,
          contentType: "application/vnd.hermes.bytecode",
          path: `sha256/cc/${"c".repeat(64)}`,
        }],
        createdAt: "2026-12-10T12:00:00Z",
        source: { commit: "abc123", buildId: "build-42" },
        keyId: "key-1",
        signature: { algorithm: "Ed25519" as const, keyId: "key-1", signature: "A".repeat(86) },
      },
      artifacts: [{ artifactId: `sha256:${"c".repeat(64)}`, url: "https://cdn.example.invalid/bundle", expiresAt: "2026-12-10T12:30:00Z" }],
    };

    expect(UpdateCheckResponseSchema.safeParse(base).success).toBe(false);
    expect(UpdateCheckResponseSchema.safeParse({
      ...base,
      deployment: { ...publicDeployment, policy: { ...publicDeployment.policy, approvalId: "approval-123", policyVersion: "2026.12" } },
    }).success).toBe(true);
    expect(UpdateCheckResponseSchema.safeParse({
      ...base,
      deployment: {
        ...publicDeployment,
        policy: { distributionProfile: "internal", changeClass: "native" },
      },
    }).success).toBe(false);
  });
});
