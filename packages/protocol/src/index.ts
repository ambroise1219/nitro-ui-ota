import { z } from "zod";

export const PROTOCOL_VERSION = 1 as const;

export const PlatformSchema = z.enum(["ios", "android"]);
export type Platform = z.infer<typeof PlatformSchema>;

export const EnvironmentSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
export type Environment = z.infer<typeof EnvironmentSchema>;

export const IdentifierSchema = z.string().uuid();
export const PublicApplicationIdSchema = z
  .string()
  .regex(/^app_pub_[A-Za-z0-9_-]{16,80}$/);
export const ReleaseIdSchema = z.string().regex(/^rel_[A-Za-z0-9_-]{8,80}$/);
export const DeploymentIdSchema = z.string().regex(/^dep_[A-Za-z0-9_-]{8,80}$/);
export const RolloutIdSchema = z.string().regex(/^rollout_[A-Za-z0-9_-]{8,80}$/);
export const Sha256Schema = z.string().regex(/^[a-f0-9]{64}$/);
export const Sha256FingerprintSchema = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const BundleFormatSchema = z.string().min(1).max(80);
export const DistributionProfileSchema = z.enum(["internal", "app-store-public", "google-play-public"]);
export type DistributionProfile = z.infer<typeof DistributionProfileSchema>;
export const ChangeClassSchema = z.enum([
  "bug-fix",
  "feature",
  "ui-only",
  "asset-only",
  "security-patch",
  "native",
  "permission",
  "sdk",
]);
export type ChangeClass = z.infer<typeof ChangeClassSchema>;
export const SlugSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);

export const AdminScopeSchema = z.enum([
  "ota.read",
  "ota.apps.manage",
  "ota.releases.publish",
  "ota.deployments.manage",
  "ota.deployments.rollback",
  "ota.keys.manage",
  "ota.audit.read",
]);
export type AdminScope = z.infer<typeof AdminScopeSchema>;

export const RuntimeDescriptorSchema = z
  .object({
    fingerprint: Sha256FingerprintSchema,
    bundleFormat: BundleFormatSchema,
    frameworkId: Sha256FingerprintSchema,
  })
  .strict();
export type RuntimeDescriptor = z.infer<typeof RuntimeDescriptorSchema>;

export const ApplicationSchema = z
  .object({
    id: IdentifierSchema,
    projectId: IdentifierSchema,
    publicId: PublicApplicationIdSchema,
    name: z.string().min(1).max(120),
    slug: SlugSchema,
    status: z.enum(["active", "disabled"]),
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type Application = z.infer<typeof ApplicationSchema>;

export const RuntimeProfileSchema = z
  .object({
    id: IdentifierSchema,
    applicationId: IdentifierSchema,
    platform: PlatformSchema,
    fingerprint: Sha256FingerprintSchema,
    bundleFormat: BundleFormatSchema,
    frameworkId: Sha256FingerprintSchema,
    descriptor: z.record(z.unknown()),
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type RuntimeProfile = z.infer<typeof RuntimeProfileSchema>;

export const ChannelSchema = z
  .object({
    id: IdentifierSchema,
    applicationId: IdentifierSchema,
    platform: PlatformSchema,
    environment: EnvironmentSchema,
    name: SlugSchema,
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type Channel = z.infer<typeof ChannelSchema>;

export const ArtifactSchema = z
  .object({
    artifactId: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    kind: z.enum(["bundle", "asset-pack", "asset"]),
    sha256: Sha256Schema,
    size: z.number().int().positive().safe(),
    contentType: z.string().min(1).max(255),
    path: z.string().regex(/^sha256\/[a-f0-9]{2}\/[a-f0-9]{64}$/),
  })
  .strict()
  .refine((artifact) => artifact.artifactId === `sha256:${artifact.sha256}`, {
    message: "artifactId must be derived from sha256",
    path: ["artifactId"],
  })
  .refine((artifact) => artifact.path === `sha256/${artifact.sha256.slice(0, 2)}/${artifact.sha256}`, {
    message: "path must be the content-addressed key for sha256",
    path: ["path"],
  });
export type Artifact = z.infer<typeof ArtifactSchema>;

export const ReleaseStatusSchema = z.enum([
  "draft",
  "uploaded",
  "validating",
  "ready",
  "rejected",
  "revoked",
]);
export type ReleaseStatus = z.infer<typeof ReleaseStatusSchema>;

export const ReleaseSchema = z
  .object({
    id: IdentifierSchema,
    releaseId: ReleaseIdSchema,
    applicationId: IdentifierSchema,
    platform: PlatformSchema,
    runtimeFingerprint: Sha256FingerprintSchema,
    bundleFormat: BundleFormatSchema,
    status: ReleaseStatusSchema,
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type Release = z.infer<typeof ReleaseSchema>;

export const DeploymentStatusSchema = z.enum([
  "active",
  "paused",
  "completed",
  "superseded",
]);
export type DeploymentStatus = z.infer<typeof DeploymentStatusSchema>;

export const DeploymentSchema = z
  .object({
    id: IdentifierSchema,
    deploymentId: DeploymentIdSchema,
    applicationId: IdentifierSchema,
    channelId: IdentifierSchema,
    releaseId: ReleaseIdSchema,
    sequence: z.number().int().positive().safe(),
    status: DeploymentStatusSchema,
    rolloutPercentage: z.number().int().min(0).max(100),
    rolloutPaused: z.boolean(),
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type Deployment = z.infer<typeof DeploymentSchema>;

const ReleaseManifestBaseSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    releaseId: ReleaseIdSchema,
    application: z
      .object({
        publicId: PublicApplicationIdSchema,
        platform: PlatformSchema,
      })
      .strict(),
    runtime: RuntimeDescriptorSchema,
    artifacts: z.array(ArtifactSchema).min(1).max(256),
    createdAt: z.string().datetime({ offset: true }),
    source: z
      .object({
        commit: z.string().min(1).max(128),
        buildId: z.string().min(1).max(128),
      })
      .strict(),
    keyId: z.string().min(1).max(128),
  })
  .strict();
const hasUniqueManifestArtifacts = (manifest: { artifacts: Array<z.infer<typeof ArtifactSchema>> }) =>
  new Set(manifest.artifacts.map((artifact) => artifact.artifactId)).size === manifest.artifacts.length;

export const ReleaseManifestSchema = ReleaseManifestBaseSchema.refine(hasUniqueManifestArtifacts, {
  message: "manifest artifact IDs must be unique",
  path: ["artifacts"],
});
export type ReleaseManifest = z.infer<typeof ReleaseManifestSchema>;

const DeploymentEnvelopeBaseSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    deploymentId: DeploymentIdSchema,
    applicationPublicId: PublicApplicationIdSchema,
    platform: PlatformSchema,
    environment: EnvironmentSchema,
    channel: SlugSchema,
    sequence: z.number().int().positive().safe(),
    releaseId: ReleaseIdSchema,
    runtimeFingerprint: Sha256FingerprintSchema,
    rollout: z
      .object({
        id: RolloutIdSchema,
        percentage: z.number().int().min(0).max(100),
        paused: z.boolean(),
      })
      .strict(),
    policy: z
      .object({
        distributionProfile: DistributionProfileSchema,
        changeClass: ChangeClassSchema,
        approvalId: z.string().min(1).max(128).optional(),
        policyVersion: z.string().min(1).max(80).optional(),
      })
      .strict(),
    issuedAt: z.string().datetime({ offset: true }),
    expiresAt: z.string().datetime({ offset: true }),
    keyId: z.string().min(1).max(128),
  })
  .strict();

const deploymentLifetimeRefinement = (value: { issuedAt: string; expiresAt: string }) =>
  Date.parse(value.expiresAt) > Date.parse(value.issuedAt);

export const DeploymentEnvelopeSchema = DeploymentEnvelopeBaseSchema.refine(deploymentLifetimeRefinement, {
    message: "expiresAt must be later than issuedAt",
    path: ["expiresAt"],
  });
export type DeploymentEnvelope = z.infer<typeof DeploymentEnvelopeSchema>;

export const DetachedSignatureSchema = z
  .object({
    algorithm: z.literal("Ed25519"),
    keyId: z.string().min(1).max(128),
    signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
  })
  .strict();
export type DetachedSignature = z.infer<typeof DetachedSignatureSchema>;

export const SignedReleaseManifestSchema = ReleaseManifestBaseSchema.extend({
  signature: DetachedSignatureSchema,
})
  .strict()
  .refine(hasUniqueManifestArtifacts, {
    message: "manifest artifact IDs must be unique",
    path: ["artifacts"],
  });
export type SignedReleaseManifest = z.infer<typeof SignedReleaseManifestSchema>;

export const SignedDeploymentEnvelopeSchema = DeploymentEnvelopeBaseSchema.extend({
  signature: DetachedSignatureSchema,
})
  .strict()
  .refine(deploymentLifetimeRefinement, {
    message: "expiresAt must be later than issuedAt",
    path: ["expiresAt"],
  });
export type SignedDeploymentEnvelope = z.infer<typeof SignedDeploymentEnvelopeSchema>;

export const ClientAttestationSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    provider: z.enum(["apple-app-attest", "google-play-integrity"]),
    challengeId: IdentifierSchema,
    nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    token: z.string().min(1).max(8192),
    keyId: z.string().min(8).max(255).optional(),
  })
  .strict()
  .superRefine((attestation, context) => {
    if (attestation.provider === "apple-app-attest" && !attestation.keyId) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Apple App Attest assertions require a registered key ID.", path: ["keyId"] });
    }
    if (attestation.provider === "google-play-integrity" && attestation.keyId) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Play Integrity proofs do not use an App Attest key ID.", path: ["keyId"] });
    }
  });
export type ClientAttestation = z.infer<typeof ClientAttestationSchema>;

export const ClientAttestationRegistrationRequestSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    applicationPublicId: PublicApplicationIdSchema,
    platform: z.literal("ios"),
    installationId: z.string().min(16).max(128),
    challengeId: IdentifierSchema,
    nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    keyId: z.string().min(8).max(255),
    attestationObject: z.string().min(1).max(65536),
  })
  .strict();
export type ClientAttestationRegistrationRequest = z.infer<typeof ClientAttestationRegistrationRequestSchema>;

export const ClientAttestationRegistrationResponseSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    applicationPublicId: PublicApplicationIdSchema,
    platform: z.literal("ios"),
    installationId: z.string().min(16).max(128),
    keyId: z.string().min(8).max(255),
    publicKeySha256: Sha256Schema,
    registeredAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type ClientAttestationRegistrationResponse = z.infer<typeof ClientAttestationRegistrationResponseSchema>;

export const AttestationChallengeResponseSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    challengeId: IdentifierSchema,
    nonce: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    expiresAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type AttestationChallengeResponse = z.infer<typeof AttestationChallengeResponseSchema>;

export const UpdateCheckRequestSchema = z
  .object({
    applicationPublicId: PublicApplicationIdSchema,
    platform: PlatformSchema,
    environment: EnvironmentSchema,
    channel: SlugSchema,
    runtimeFingerprint: Sha256FingerprintSchema,
    bundleFormat: BundleFormatSchema,
    nativeVersion: z.string().max(80).optional(),
    nativeBuild: z.string().max(80).optional(),
    currentReleaseId: ReleaseIdSchema.optional(),
    installationId: z.string().min(16).max(128),
    capabilities: z.array(z.string().min(1).max(80)).max(64).optional(),
    attestation: ClientAttestationSchema.optional(),
  })
  .strict();
export type UpdateCheckRequest = z.infer<typeof UpdateCheckRequestSchema>;

/** Stable JSON payload that native attestation providers bind to their assertion. */
export function serializeUpdateCheckRequestForAttestation(input: UpdateCheckRequest, nonce: string): string {
  return JSON.stringify({
    applicationPublicId: input.applicationPublicId,
    bundleFormat: input.bundleFormat,
    capabilities: [...(input.capabilities ?? [])].sort(),
    channel: input.channel,
    currentReleaseId: input.currentReleaseId ?? null,
    environment: input.environment,
    installationId: input.installationId,
    nativeBuild: input.nativeBuild ?? null,
    nativeVersion: input.nativeVersion ?? null,
    nonce,
    platform: input.platform,
    runtimeFingerprint: input.runtimeFingerprint,
  });
}

/** Stable JSON payload for an attested, idempotent client event batch. */
export function serializeClientEventsForAttestation(input: ClientEventsBatchRequest, nonce: string): string {
  return JSON.stringify({
    applicationPublicId: input.applicationPublicId,
    events: [...input.events]
      .sort((left, right) => left.eventId < right.eventId ? -1 : left.eventId > right.eventId ? 1 : 0)
      .map((event) => ({
        deploymentId: event.deploymentId ?? null,
        detail: event.detail ?? null,
        errorCode: event.errorCode ?? null,
        eventId: event.eventId,
        installationId: event.installationId,
        occurredAt: event.occurredAt,
        releaseId: event.releaseId ?? null,
        runtimeFingerprint: event.runtimeFingerprint,
        type: event.type,
      })),
    installationId: input.installationId,
    nonce,
    platform: input.platform,
  });
}

export const DownloadArtifactSchema = z
  .object({
    artifactId: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    url: z.string().url(),
    expiresAt: z.string().datetime({ offset: true }),
  })
  .strict();
export type DownloadArtifact = z.infer<typeof DownloadArtifactSchema>;

const UpdateCheckResponseBaseSchema = z.discriminatedUnion("status", [
  z.object({ status: z.literal("no-update") }).strict(),
  z
    .object({
      status: z.literal("update"),
      deployment: SignedDeploymentEnvelopeSchema,
      release: SignedReleaseManifestSchema,
      artifacts: z.array(DownloadArtifactSchema).min(1).max(256),
    })
    .strict(),
]);

export const UpdateCheckResponseSchema = UpdateCheckResponseBaseSchema.superRefine(
  (response: z.infer<typeof UpdateCheckResponseBaseSchema>, context) => {
  if (response.status !== "update") return;
  const { deployment, release, artifacts } = response;

  if (deployment.applicationPublicId !== release.application.publicId) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Deployment and release application IDs must match.", path: ["release", "application", "publicId"] });
  }
  if (deployment.platform !== release.application.platform) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Deployment and release platforms must match.", path: ["release", "application", "platform"] });
  }
  if (deployment.releaseId !== release.releaseId) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Deployment and release IDs must match.", path: ["release", "releaseId"] });
  }
  if (deployment.runtimeFingerprint !== release.runtime.fingerprint) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Deployment and release runtime fingerprints must match.", path: ["release", "runtime", "fingerprint"] });
  }
  if (deployment.keyId !== deployment.signature.keyId) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Deployment signature key ID must match its payload.", path: ["deployment", "signature", "keyId"] });
  }
  if (release.keyId !== release.signature.keyId) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Release signature key ID must match its payload.", path: ["release", "signature", "keyId"] });
  }
  if (deployment.rollout.paused || deployment.rollout.percentage === 0) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "A paused or zero-percent rollout cannot be returned as an update.", path: ["deployment", "rollout"] });
  }
  if (["native", "permission", "sdk"].includes(deployment.policy.changeClass)) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Native, permission and SDK changes cannot be delivered through OTA.", path: ["deployment", "policy", "changeClass"] });
  }
  if (
    deployment.policy.distributionProfile !== "internal" &&
    (!deployment.policy.approvalId || !deployment.policy.policyVersion)
  ) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Public store deployments require a versioned policy approval.", path: ["deployment", "policy"] });
  }

  const manifestIds = release.artifacts.map((artifact) => artifact.artifactId).sort();
  const downloadIds = artifacts.map((artifact) => artifact.artifactId).sort();
  if (
    new Set(downloadIds).size !== downloadIds.length ||
    manifestIds.length !== downloadIds.length ||
    manifestIds.some((artifactId, index) => artifactId !== downloadIds[index])
  ) {
    context.addIssue({ code: z.ZodIssueCode.custom, message: "Download URLs must cover every manifest artifact exactly once.", path: ["artifacts"] });
  }
  artifacts.forEach((artifact, index) => {
    if (Date.parse(artifact.expiresAt) > Date.parse(deployment.expiresAt)) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Download URLs cannot outlive their deployment.", path: ["artifacts", index, "expiresAt"] });
    }
  });
  },
);
export type UpdateCheckResponse = z.infer<typeof UpdateCheckResponseBaseSchema>;

export const ClientEventTypeSchema = z.enum([
  "update_check",
  "download_started",
  "download_completed",
  "signature_failed",
  "hash_failed",
  "compatibility_failed",
  "activation_pending",
  "startup_confirmed",
  "startup_failed",
  "rollback",
  "update_rejected",
]);
export type ClientEventType = z.infer<typeof ClientEventTypeSchema>;

export const ClientErrorCodeSchema = z.enum([
  "APP_UNKNOWN",
  "PLATFORM_UNSUPPORTED",
  "CHANNEL_UNKNOWN",
  "RUNTIME_MISMATCH",
  "BUNDLE_FORMAT_UNSUPPORTED",
  "RELEASE_NOT_READY",
  "RELEASE_REVOKED",
  "POLICY_REJECTED",
  "SIGNATURE_INVALID",
  "ARTIFACT_HASH_MISMATCH",
  "DEPLOYMENT_REPLAY",
  "ROLLOUT_NOT_ELIGIBLE",
  "RATE_LIMITED",
  "UPLOAD_INCOMPLETE",
  "IDEMPOTENCY_CONFLICT",
  "SERVICE_UNAVAILABLE",
  "INSTALLATION_MISMATCH",
  "CLIENT_ATTESTATION_REQUIRED",
  "CLIENT_ATTESTATION_INVALID",
  "CLIENT_ATTESTATION_REPLAY",
  "CLIENT_ATTESTATION_UNAVAILABLE",
  "CLIENT_ATTESTATION_NOT_REGISTERED",
  "DISTRIBUTION_POLICY_UNAVAILABLE",
]);
export type ClientErrorCode = z.infer<typeof ClientErrorCodeSchema>;

// Printable text only: C0/C1 control characters (newlines, ESC…) are refused.
export const ClientEventDetailSchema = z
  .string()
  .min(1)
  .max(500)
  .refine((value) => !/[\u0000-\u001f\u007f-\u009f]/.test(value), "Event detail must be printable text.");

export const ClientEventSchema = z
  .object({
    eventId: z.string().min(8).max(128),
    installationId: z.string().min(16).max(128),
    deploymentId: DeploymentIdSchema.optional(),
    releaseId: ReleaseIdSchema.optional(),
    runtimeFingerprint: Sha256FingerprintSchema,
    occurredAt: z.string().datetime({ offset: true }),
    type: ClientEventTypeSchema,
    errorCode: ClientErrorCodeSchema.optional(),
    // Diagnostic text for operators (exception class and message, step, HTTP status). Never user input, tokens or URLs.
    // Control characters are refused so a hostile client cannot inject terminal sequences into an admin console.
    detail: ClientEventDetailSchema.optional(),
  })
  .strict()
  .superRefine((event, context) => {
    const hasDeployment = event.deploymentId !== undefined;
    const hasRelease = event.releaseId !== undefined;
    if (event.type === "update_check") {
      if (hasDeployment !== hasRelease) {
        context.addIssue({ code: z.ZodIssueCode.custom, message: "An update-check event must include both deploymentId and releaseId, or neither." });
      }
    } else if (!hasDeployment || !hasRelease) {
      context.addIssue({ code: z.ZodIssueCode.custom, message: "Lifecycle events require deploymentId and releaseId." });
    }
  });
export type ClientEvent = z.infer<typeof ClientEventSchema>;

export const ClientEventsBatchRequestSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    applicationPublicId: PublicApplicationIdSchema,
    platform: PlatformSchema,
    installationId: z.string().min(16).max(128),
    events: z.array(ClientEventSchema).min(1).max(100),
    // Absent only for an application platform configured with attestationMode "optional".
    attestation: ClientAttestationSchema.optional(),
  })
  .strict()
  .superRefine((batch, context) => {
    const eventIds = new Set<string>();
    batch.events.forEach((event, index) => {
      if (event.installationId !== batch.installationId) {
        context.addIssue({ code: z.ZodIssueCode.custom, message: "Every event must belong to the batch installation.", path: ["events", index, "installationId"] });
      }
      if (eventIds.has(event.eventId)) {
        context.addIssue({ code: z.ZodIssueCode.custom, message: "Event IDs must be unique within a batch.", path: ["events", index, "eventId"] });
      }
      eventIds.add(event.eventId);
    });
  });
export type ClientEventsBatchRequest = z.infer<typeof ClientEventsBatchRequestSchema>;

export const ClientEventsBatchResponseSchema = z
  .object({
    schemaVersion: z.literal(PROTOCOL_VERSION),
    accepted: z.number().int().min(0).max(100),
    duplicates: z.number().int().min(0).max(100),
  })
  .strict();
export type ClientEventsBatchResponse = z.infer<typeof ClientEventsBatchResponseSchema>;

export const ApiErrorSchema = z
  .object({
    error: z
      .object({
        code: z.string().min(1),
        message: z.string().min(1),
        correlationId: z.string().optional(),
      })
      .strict(),
  })
  .strict();
export type ApiError = z.infer<typeof ApiErrorSchema>;
