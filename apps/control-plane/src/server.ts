import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import swagger from "@fastify/swagger";
import {
  DeploymentEnvelopeSchema,
  AttestationChallengeResponseSchema,
  ClientAttestationRegistrationRequestSchema,
  ClientAttestationRegistrationResponseSchema,
  ClientEventsBatchRequestSchema,
  ClientEventsBatchResponseSchema,
  ChangeClassSchema,
  DistributionProfileSchema,
  DetachedSignatureSchema,
  SignedReleaseManifestSchema,
  RuntimeDescriptorSchema,
  UpdateCheckRequestSchema,
  UpdateCheckResponseSchema,
  type ChangeClass,
  type ClientAttestation,
  type DistributionProfile,
  type Platform,
} from "@ota/protocol";
import type { Pool, PoolClient } from "pg";
import { hashBytes } from "@ota/security";
import {
  computeUpdateCheckRequestHash,
  computeClientEventsRequestHash,
  hashAttestationNonce,
  type ClientAttestationRegistrationVerifier,
  type ClientAttestationVerifier,
  type VerifiedClientAttestation,
  type VerifiedClientAttestationRegistration,
} from "./attestation.js";
import { adminScopePreHandler, registerAdminTransactionLifecycle } from "./auth.js";
import { databaseReadiness, withTenantTransaction } from "./db.js";
import { PostgresRateLimiter, type RateLimiter } from "./rate-limit.js";
import type { DistributionPolicyEvaluator } from "./policy.js";
import { computeRuntimeDescriptorFingerprint, type UpdateDeliveryDependencies, type VerifiedRuntimeDescriptor } from "./signing.js";
import { registerReleaseLifecycle } from "./release-lifecycle.js";
import { registerAdminInstallations } from "./admin-installations.js";
import { registerArtifactDownloadRoute } from "./artifact-downloads.js";
import { EventIngestionError, ingestClientEvents, recordDelivery } from "./telemetry.js";
import type { ArtifactStore } from "@ota/storage";

interface ServerDependencies extends UpdateDeliveryDependencies {
  pool: Pool;
  clientPool: Pool;
  attestationPool: Pool;
  logger?: boolean;
  clientAttestationVerifier?: ClientAttestationVerifier;
  clientAttestationRegistrationVerifier?: ClientAttestationRegistrationVerifier;
  rateLimiter?: RateLimiter;
  distributionPolicyEvaluator?: DistributionPolicyEvaluator;
  artifactStore?: ArtifactStore;
}

interface Cursor {
  createdAt: string;
  id: string;
}

interface ClientApiError {
  statusCode: number;
  code: string;
  message: string;
}

const CreateProjectSchema = {
  type: "object",
  additionalProperties: false,
  required: ["name", "slug"],
  properties: {
    name: { type: "string", minLength: 1, maxLength: 120 },
    slug: { type: "string", pattern: "^[a-z0-9]+(-[a-z0-9]+)*$", maxLength: 64 },
  },
} as const;

const CreateApplicationSchema = {
  type: "object",
  additionalProperties: false,
  required: ["projectId", "name", "slug", "platforms"],
  properties: {
    projectId: { type: "string", format: "uuid" },
    name: { type: "string", minLength: 1, maxLength: 120 },
    slug: { type: "string", pattern: "^[a-z0-9]+(-[a-z0-9]+)*$", maxLength: 64 },
    platforms: {
      type: "array",
      minItems: 1,
      uniqueItems: true,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["platform", "applicationIdentifier", "attestationConfig"],
        properties: {
          platform: { type: "string", enum: ["ios", "android"] },
          applicationIdentifier: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]$", maxLength: 255 },
          attestationConfig: {
            type: "object",
            additionalProperties: false,
            properties: {
              teamId: { type: "string", minLength: 10, maxLength: 20 },
              appAttestEnvironment: { type: "string", enum: ["development", "production"] },
              signingCertificateSha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
              attestationMode: { type: "string", enum: ["required", "optional"] },
            },
          },
        },
      },
    },
  },
} as const;

const CreateRuntimeSchema = {
  type: "object",
  additionalProperties: false,
  required: ["descriptor"],
  properties: {
    descriptor: {
      type: "object",
      additionalProperties: false,
      required: ["schemaVersion", "applicationId", "runtime", "keyId", "signature"],
      properties: {
        schemaVersion: { const: 1 },
        applicationId: { type: "string", format: "uuid" },
        runtime: { type: "object", additionalProperties: true },
        keyId: { type: "string", minLength: 1, maxLength: 128 },
        signature: { type: "object" },
      },
    },
  },
} as const;

const UpdateCheckJsonSchema = {
  type: "object",
  additionalProperties: false,
  required: [
    "applicationPublicId",
    "platform",
    "environment",
    "channel",
    "runtimeFingerprint",
    "bundleFormat",
    "installationId",
  ],
  properties: {
    applicationPublicId: { type: "string", pattern: "^app_pub_[A-Za-z0-9_-]{16,80}$" },
    platform: { type: "string", enum: ["ios", "android"] },
    environment: { type: "string", pattern: "^[a-z0-9]+(-[a-z0-9]+)*$", maxLength: 64 },
    channel: { type: "string", pattern: "^[a-z0-9]+(-[a-z0-9]+)*$", maxLength: 64 },
    runtimeFingerprint: { type: "string", pattern: "^sha256:[a-f0-9]{64}$" },
    bundleFormat: { type: "string", minLength: 1, maxLength: 80 },
    nativeVersion: { type: "string", maxLength: 80 },
    nativeBuild: { type: "string", maxLength: 80 },
    currentReleaseId: { type: "string", pattern: "^rel_[A-Za-z0-9_-]{8,80}$" },
    installationId: { type: "string", minLength: 16, maxLength: 128 },
    capabilities: { type: "array", maxItems: 64, items: { type: "string", minLength: 1, maxLength: 80 } },
    attestation: {
      type: "object",
      additionalProperties: false,
      required: ["schemaVersion", "provider", "challengeId", "nonce", "token"],
      properties: {
        schemaVersion: { const: 1 },
        provider: { type: "string", enum: ["apple-app-attest", "google-play-integrity"] },
        challengeId: { type: "string", format: "uuid" },
        nonce: { type: "string", pattern: "^[A-Za-z0-9_-]{43}$" },
        token: { type: "string", minLength: 1, maxLength: 8192 },
        keyId: { type: "string", minLength: 8, maxLength: 255 },
      },
    },
  },
} as const;

function sendError(reply: FastifyReply, statusCode: number, code: string, message: string) {
  return reply.code(statusCode).send({ error: { code, message } });
}

function encodeCursor(cursor: Cursor): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

function decodeCursor(value: string | undefined): Cursor | null | false {
  if (!value) return null;
  try {
    const decoded: unknown = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
    if (
      typeof decoded !== "object" ||
      decoded === null ||
      typeof (decoded as Cursor).createdAt !== "string" ||
      Number.isNaN(Date.parse((decoded as Cursor).createdAt)) ||
      typeof (decoded as Cursor).id !== "string" ||
      !/^[0-9a-f-]{36}$/i.test((decoded as Cursor).id)
    ) {
      return false;
    }
    return decoded as Cursor;
  } catch {
    return false;
  }
}

function mapDatabaseConflict(error: unknown, reply: FastifyReply) {
  if (typeof error === "object" && error !== null && "code" in error && error.code === "23505") {
    return sendError(reply, 409, "CONFLICT", "A resource with the same identifier already exists.");
  }
  throw error;
}

function writeAuditEvent(
  client: PoolClient,
  input: {
    organizationId: string;
    tokenId?: string | null;
    actorType?: "api_token" | "bootstrap" | "system";
    action: string;
    resourceType: string;
    resourceId: string;
    metadata?: Record<string, unknown>;
  },
) {
  return client.query(
    `INSERT INTO audit_events
      (id, organization_id, actor_type, actor_token_id, action, resource_type, resource_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
    [
      randomUUID(),
      input.organizationId,
      input.actorType ?? "api_token",
      input.tokenId ?? null,
      input.action,
      input.resourceType,
      input.resourceId,
      JSON.stringify(input.metadata ?? {}),
    ],
  );
}

function isRolloutEligible(installationId: string, salt: Buffer, percentage: number): boolean {
  if (percentage <= 0) return false;
  if (percentage >= 100) return true;
  const digest = createHmac("sha256", salt).update(installationId, "utf8").digest();
  return digest.readUInt32BE(0) % 100 < percentage;
}

function isAllowedDownloadUrl(value: string): boolean {
  const url = new URL(value);
  if (url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  return process.env.NODE_ENV !== "production" &&
    url.protocol === "http:" &&
    ["localhost", "127.0.0.1", "::1", "[::1]"].includes(url.hostname);
}

function clientApiError(error: ClientApiError) {
  return { kind: "error" as const, error };
}

function isLoopbackAddress(address: string): boolean {
  return ["127.0.0.1", "::1", "[::1]", "::ffff:127.0.0.1"].includes(address);
}

function isLocalDevelopmentBypass(address: string, environment: string): boolean {
  return process.env.NODE_ENV !== "production" &&
    process.env.OTA_ALLOW_UNATTESTED_LOCAL === "true" &&
    environment === "development" &&
    isLoopbackAddress(address);
}

/**
 * Whether this application platform accepts clients without a provider attestation (attestationMode "optional").
 * Signed releases and deployments and artifact digests are still verified by the client; only the proof that the
 * caller is the genuine store-installed app is waived, e.g. for sideloaded builds. A proof that is sent is still verified.
 */
async function allowsUnattestedClient(pool: Pool, applicationPublicId: string, platform: Platform): Promise<boolean> {
  const index = await pool.query<{ organization_id: string; application_id: string }>(
    "SELECT organization_id, application_id FROM public_app_index WHERE public_id = $1",
    [applicationPublicId],
  );
  const record = index.rows[0];
  if (!record) return false;
  return withTenantTransaction(pool, record.organization_id, async (client) => {
    const result = await client.query<{ mode: string | null }>(
      `SELECT attestation_config->>'attestationMode' AS mode FROM app_platforms
       WHERE organization_id = $1 AND application_id = $2 AND platform = $3`,
      [record.organization_id, record.application_id, platform],
    );
    return result.rows[0]?.mode === "optional";
  });
}

class AttestationReplayError extends Error {}

async function consumeVerifiedAttestation(
  pool: Pool,
  challengeId: string,
  keyContext?: { organizationId: string; applicationId: string; keyRecordId: string; assertionCounter: number },
): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL row_security = on");
    if (keyContext) {
      await client.query("SELECT set_config('app.organization_id', $1, true)", [keyContext.organizationId]);
    }
    const consumed = await client.query(
      `UPDATE client_attestation_challenges SET consumed_at = now()
       WHERE id = $1 AND consumed_at IS NULL AND expires_at > now() RETURNING id`,
      [challengeId],
    );
    if (consumed.rowCount === 0) throw new AttestationReplayError("challenge replay");
    if (keyContext) {
      const updated = await client.query(
        `UPDATE client_attestation_keys SET assertion_counter = $1, last_verified_at = now()
         WHERE organization_id = $2 AND application_id = $3 AND id = $4
           AND assertion_counter < $1 AND revoked_at IS NULL RETURNING id`,
        [keyContext.assertionCounter, keyContext.organizationId, keyContext.applicationId, keyContext.keyRecordId],
      );
      if (updated.rowCount === 0) throw new AttestationReplayError("assertion counter replay");
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function validateAttestationChallenge(pool: Pool, challengeId: string, nonce: string): Promise<ClientApiError | null> {
  const challengeResult = await pool.query<{ nonce_hash: Buffer; expires_at: Date; consumed_at: Date | null }>(
    `SELECT nonce_hash, expires_at, consumed_at
     FROM client_attestation_challenges
     WHERE id = $1`,
    [challengeId],
  );
  const challenge = challengeResult.rows[0];
  if (!challenge || challenge.consumed_at || challenge.expires_at.getTime() <= Date.now()) {
    return { statusCode: 409, code: "CLIENT_ATTESTATION_REPLAY", message: "The attestation challenge is expired or has already been used." };
  }

  let nonceHash: Buffer;
  try {
    nonceHash = hashAttestationNonce(nonce);
  } catch {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The client attestation is invalid." };
  }
  if (challenge.nonce_hash.length !== nonceHash.length || !timingSafeEqual(challenge.nonce_hash, nonceHash)) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The client attestation is invalid." };
  }
  return null;
}

async function verifyClientAttestation(
  pool: Pool,
  input: Pick<ReturnType<typeof UpdateCheckRequestSchema.parse>, "applicationPublicId" | "platform" | "installationId">,
  attestation: ClientAttestation,
  requestHash: string,
  verifier: ClientAttestationVerifier,
): Promise<(VerifiedClientAttestation & { organizationId?: string; applicationId?: string }) | ClientApiError> {
  const challengeError = await validateAttestationChallenge(pool, attestation.challengeId, attestation.nonce);
  if (challengeError) return challengeError;

  const provider = input.platform === "ios" ? "apple-app-attest" : "google-play-integrity";
  if (attestation.provider !== provider || (input.platform === "ios" && !attestation.keyId) || (input.platform === "android" && attestation.keyId)) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The attestation provider does not match the native platform." };
  }

  let keyIndex: { organization_id: string; application_id: string; attestation_key_record_id: string } | undefined;
  let keyRecord: {
    id: string;
    key_id: string;
    application_identifier: string;
    team_id: string;
    app_attest_environment: "development" | "production";
    public_key: Buffer;
    receipt: Buffer;
    risk_metadata: Record<string, unknown>;
    assertion_counter: string;
  } | undefined;
  if (input.platform === "ios") {
    const keyIndexResult = await pool.query<{ organization_id: string; application_id: string; attestation_key_record_id: string }>(
      `SELECT organization_id, application_id, attestation_key_record_id
       FROM client_attestation_key_index
       WHERE application_public_id = $1 AND platform = 'ios' AND installation_id = $2 AND key_id = $3`,
      [input.applicationPublicId, input.installationId, attestation.keyId],
    );
    keyIndex = keyIndexResult.rows[0];
    if (!keyIndex) {
      return { statusCode: 401, code: "CLIENT_ATTESTATION_NOT_REGISTERED", message: "This App Attest key has not been registered for the application installation." };
    }
    keyRecord = await withTenantTransaction(pool, keyIndex.organization_id, async (client) => {
      const result = await client.query<NonNullable<typeof keyRecord>>(
        `SELECT id, key_id, application_identifier, team_id, app_attest_environment,
                public_key, receipt, risk_metadata, assertion_counter::text
         FROM client_attestation_keys
         WHERE organization_id = $1 AND application_id = $2 AND id = $3
           AND installation_id = $4 AND key_id = $5 AND revoked_at IS NULL`,
        [keyIndex!.organization_id, keyIndex!.application_id, keyIndex!.attestation_key_record_id, input.installationId, attestation.keyId],
      );
      return result.rows[0];
    });
    if (!keyRecord) {
      return { statusCode: 401, code: "CLIENT_ATTESTATION_NOT_REGISTERED", message: "This App Attest key is not active for the application installation." };
    }
  }

  let verified: VerifiedClientAttestation;
  try {
    verified = await verifier.verify({
      provider,
      version: 1,
      token: attestation.token,
      nonce: attestation.nonce,
      requestHash,
      applicationPublicId: input.applicationPublicId,
      platform: input.platform,
      installationId: input.installationId,
      keyId: keyRecord?.key_id,
      publicKey: keyRecord?.public_key,
      receipt: keyRecord?.receipt,
      riskMetadata: keyRecord?.risk_metadata,
      previousCounter: keyRecord ? Number(keyRecord.assertion_counter) : undefined,
      expectedApplicationIdentifier: keyRecord?.application_identifier,
      expectedTeamId: keyRecord?.team_id,
      expectedAppAttestEnvironment: keyRecord?.app_attest_environment,
    });
  } catch {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The client attestation is invalid." };
  }

  if (
    !verified.applicationIdentifier ||
    verified.platform !== input.platform ||
    verified.installationId !== input.installationId ||
    verified.requestHash !== requestHash
  ) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The client attestation does not match this application request." };
  }
  if (
    input.platform === "ios" &&
    (!keyRecord || verified.applicationIdentifier !== keyRecord.application_identifier ||
      verified.teamId !== keyRecord.team_id || verified.appAttestEnvironment !== keyRecord.app_attest_environment ||
      verified.keyId !== keyRecord.key_id || !Number.isSafeInteger(verified.assertionCounter) ||
      verified.assertionCounter! <= Number(keyRecord.assertion_counter))
  ) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The App Attest assertion or registered key identity is invalid." };
  }
  if (
    input.platform === "android" &&
    (!verified.signingCertificateSha256 || !/^[a-f0-9]{64}$/.test(verified.signingCertificateSha256))
  ) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The Play Integrity signing identity is invalid." };
  }

  try {
    await consumeVerifiedAttestation(
      pool,
      attestation.challengeId,
      keyRecord && keyIndex
        ? {
            organizationId: keyIndex.organization_id,
            applicationId: keyIndex.application_id,
            keyRecordId: keyRecord.id,
            assertionCounter: verified.assertionCounter!,
          }
        : undefined,
    );
  } catch (error) {
    if (error instanceof AttestationReplayError) {
      return { statusCode: 409, code: "CLIENT_ATTESTATION_REPLAY", message: "The attestation challenge or provider counter has already been used." };
    }
    throw error;
  }
  return {
    ...verified,
    ...(keyRecord && keyIndex ? {
      attestationKeyId: keyRecord.key_id,
      organizationId: keyIndex.organization_id,
      applicationId: keyIndex.application_id,
    } : {}),
  };
}

async function verifyApplicationPlatformIdentity(
  client: PoolClient,
  organizationId: string,
  applicationId: string,
  input: Pick<ReturnType<typeof UpdateCheckRequestSchema.parse>, "platform" | "installationId">,
  verified: VerifiedClientAttestation,
): Promise<{ assertionCounter?: number; attestationKeyId?: string } | ClientApiError> {
  const result = await client.query<{ application_identifier: string; attestation_config: Record<string, unknown> }>(
    `SELECT application_identifier, attestation_config
     FROM app_platforms
     WHERE organization_id = $1 AND application_id = $2 AND platform = $3`,
    [organizationId, applicationId, input.platform],
  );
  const platform = result.rows[0];
  if (!platform) return { statusCode: 409, code: "PLATFORM_UNSUPPORTED", message: "The application does not support this platform." };
  if (verified.applicationIdentifier !== platform.application_identifier) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The attested application identity does not match this application." };
  }

  const config = platform.attestation_config ?? {};
  if (input.platform === "ios") {
    if (!config.teamId || !config.appAttestEnvironment) {
      return { statusCode: 503, code: "CLIENT_ATTESTATION_UNAVAILABLE", message: "The application App Attest identity is not configured." };
    }
    if (verified.teamId !== config.teamId || verified.appAttestEnvironment !== config.appAttestEnvironment) {
      return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The App Attest team or environment does not match this application." };
    }
    if (!verified.attestationKeyId || verified.keyId !== verified.attestationKeyId || !Number.isSafeInteger(verified.assertionCounter)) {
      return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The App Attest key does not match this installation." };
    }
    return { assertionCounter: verified.assertionCounter, attestationKeyId: verified.attestationKeyId };
  }

  if (!config.signingCertificateSha256) {
    return { statusCode: 503, code: "CLIENT_ATTESTATION_UNAVAILABLE", message: "The Play Integrity signing identity is not configured." };
  }
  if (verified.signingCertificateSha256 !== config.signingCertificateSha256) {
    return { statusCode: 401, code: "CLIENT_ATTESTATION_INVALID", message: "The Play Integrity signing certificate does not match this application." };
  }
  return {};
}

async function enforceRateLimit(
  limiter: RateLimiter,
  request: FastifyRequest,
  reply: FastifyReply,
  route: string,
  limit: number,
  windowSeconds: number,
  applicationPublicId?: string,
  installationId?: string,
): Promise<boolean> {
  try {
    const decision = await limiter.consume({
      key: [route, request.ip, applicationPublicId ?? "", installationId ?? ""].join("\0"),
      limit,
      windowSeconds,
    });
    reply.header("RateLimit-Limit", String(limit));
    reply.header("RateLimit-Remaining", String(decision.remaining));
    if (decision.allowed) return true;
    reply.header("Retry-After", String(decision.retryAfterSeconds));
    sendError(reply, 429, "RATE_LIMITED", "Too many requests. Retry after the indicated delay.");
    return false;
  } catch {
    sendError(reply, 503, "RATE_LIMIT_UNAVAILABLE", "Request rate limiting is temporarily unavailable.");
    return false;
  }
}

async function buildUpdateResponse(
  client: PoolClient,
  organizationId: string,
  applicationId: string,
  input: ReturnType<typeof UpdateCheckRequestSchema.parse>,
  dependencies: ServerDependencies,
  attestationCounter?: number,
  attestationKeyId?: string,
) {
  const applicationResult = await client.query<{
    id: string;
    public_id: string;
    status: string;
  }>(
    `SELECT id, public_id, status
     FROM applications
     WHERE organization_id = $1 AND id = $2`,
    [organizationId, applicationId],
  );
  const application = applicationResult.rows[0];
  if (!application || application.status !== "active") {
    return clientApiError({ statusCode: 404, code: "APP_UNKNOWN", message: "Application is unknown." });
  }

  const platformResult = await client.query<{ id: string; application_identifier: string }>(
    `SELECT id, application_identifier FROM app_platforms
     WHERE organization_id = $1 AND application_id = $2 AND platform = $3`,
    [organizationId, applicationId, input.platform],
  );
  const appPlatform = platformResult.rows[0];
  if (!appPlatform) {
    return clientApiError({
      statusCode: 409,
      code: "PLATFORM_UNSUPPORTED",
      message: "The application does not support this platform.",
    });
  }

  const environmentResult = await client.query<{ id: string }>(
    `SELECT id FROM environments
     WHERE organization_id = $1 AND application_id = $2 AND name = $3`,
    [organizationId, applicationId, input.environment],
  );
  const environment = environmentResult.rows[0];
  if (!environment) {
    return clientApiError({ statusCode: 404, code: "CHANNEL_UNKNOWN", message: "Channel is unknown." });
  }

  const channelResult = await client.query<{ id: string }>(
    `SELECT id FROM channels
     WHERE organization_id = $1
       AND application_id = $2
       AND app_platform_id = $3
       AND environment_id = $4
       AND name = $5`,
    [organizationId, applicationId, appPlatform.id, environment.id, input.channel],
  );
  const channel = channelResult.rows[0];
  if (!channel) {
    return clientApiError({ statusCode: 404, code: "CHANNEL_UNKNOWN", message: "Channel is unknown." });
  }

  const runtimeResult = await client.query<{
    id: string;
    bundle_format: string;
    framework_id: string;
  }>(
    `SELECT id, bundle_format, framework_id
     FROM runtime_profiles
     WHERE organization_id = $1 AND app_platform_id = $2 AND fingerprint = $3`,
    [organizationId, appPlatform.id, input.runtimeFingerprint],
  );
  const runtime = runtimeResult.rows.find((row) => row.bundle_format === input.bundleFormat);
  if (!runtime) {
    const code = runtimeResult.rows.length > 0 ? "BUNDLE_FORMAT_UNSUPPORTED" : "RUNTIME_MISMATCH";
    return clientApiError({
      statusCode: 409,
      code,
      message: code === "RUNTIME_MISMATCH" ? "The runtime fingerprint is not registered." : "The bundle format is unsupported for this runtime.",
    });
  }

  const installation = await client.query(
    `INSERT INTO installations
      (id, organization_id, application_id, app_platform_id, installation_id, platform, attestation_key_id, attestation_counter)
     VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8::bigint, 0))
     ON CONFLICT (organization_id, application_id, installation_id)
     DO UPDATE SET
       last_seen_at = now(),
       attestation_key_id = COALESCE(installations.attestation_key_id, EXCLUDED.attestation_key_id),
       attestation_counter = CASE WHEN $8::bigint IS NULL THEN installations.attestation_counter ELSE EXCLUDED.attestation_counter END
       WHERE installations.app_platform_id = EXCLUDED.app_platform_id
         AND ($7::text IS NULL OR installations.attestation_key_id IS NULL OR installations.attestation_key_id = EXCLUDED.attestation_key_id)
         AND ($8::bigint IS NULL OR installations.attestation_counter < EXCLUDED.attestation_counter)
     RETURNING id`,
    [randomUUID(), organizationId, applicationId, appPlatform.id, input.installationId, input.platform, attestationKeyId ?? null, attestationCounter ?? null],
  );
  if (installation.rowCount === 0) {
    return clientApiError({
      statusCode: 409,
      code: attestationCounter === undefined && attestationKeyId === undefined ? "INSTALLATION_MISMATCH" : "CLIENT_ATTESTATION_REPLAY",
      message: attestationCounter === undefined && attestationKeyId === undefined ? "The installation is registered for another platform." : "The attestation key or counter was already used.",
    });
  }

  const deploymentResult = await client.query<{
    id: string;
    deployment_id: string;
    sequence: string;
    status: string;
    rollout_id: string;
    rollout_percentage: number;
    rollout_paused: boolean;
    rollout_salt: Buffer;
    distribution_profile: string;
    change_class: string;
    issued_at: Date;
    expires_at: Date;
    release_internal_id: string;
    release_id: string;
    release_status: string;
    source_commit: string;
    build_id: string;
    release_created_at: Date;
    manifest: unknown;
    runtime_profile_id: string;
    runtime_fingerprint: string;
    bundle_format: string;
    framework_id: string;
  }>(
    `SELECT
       deployment.id,
       deployment.deployment_id,
       deployment.sequence::text,
       deployment.status,
       deployment.rollout_id,
       deployment.rollout_percentage,
       deployment.rollout_paused,
       deployment.rollout_salt,
       deployment.distribution_profile,
       deployment.change_class,
       deployment.issued_at,
       deployment.expires_at,
       release.id AS release_internal_id,
       release.release_id,
       release.status AS release_status,
       release.source_commit,
       release.build_id,
       release.created_at AS release_created_at,
       manifest.manifest,
       profile.id AS runtime_profile_id,
       profile.fingerprint AS runtime_fingerprint,
       profile.bundle_format,
       profile.framework_id
     FROM deployments AS deployment
     JOIN releases AS release
       ON release.organization_id = deployment.organization_id AND release.id = deployment.release_id
     JOIN runtime_profiles AS profile
       ON profile.organization_id = deployment.organization_id AND profile.id = deployment.runtime_profile_id
     LEFT JOIN release_manifests AS manifest
       ON manifest.organization_id = release.organization_id AND manifest.release_id = release.id
     WHERE deployment.organization_id = $1
       AND deployment.application_id = $2
       AND deployment.channel_id = $3
       AND deployment.status IN ('active', 'paused')
     ORDER BY deployment.sequence DESC
     LIMIT 1`,
    [organizationId, applicationId, channel.id],
  );
  const deployment = deploymentResult.rows[0];
  if (!deployment || deployment.status === "paused" || deployment.rollout_paused) {
    return { kind: "ok" as const, body: { status: "no-update" as const } };
  }
  if (deployment.runtime_profile_id !== runtime.id || deployment.runtime_fingerprint !== input.runtimeFingerprint) {
    return clientApiError({ statusCode: 409, code: "RUNTIME_MISMATCH", message: "The deployment targets another runtime." });
  }
  if (deployment.release_status === "revoked") {
    return clientApiError({ statusCode: 409, code: "RELEASE_REVOKED", message: "The target release has been revoked." });
  }
  if (deployment.release_status !== "ready") {
    return clientApiError({ statusCode: 409, code: "RELEASE_NOT_READY", message: "The target release is not ready." });
  }
  if (
    input.currentReleaseId === deployment.release_id ||
    deployment.expires_at.getTime() <= Date.now() ||
    deployment.issued_at.getTime() > Date.now()
  ) {
    return { kind: "ok" as const, body: { status: "no-update" as const } };
  }
  if (!isRolloutEligible(input.installationId, deployment.rollout_salt, deployment.rollout_percentage)) {
    return { kind: "ok" as const, body: { status: "no-update" as const } };
  }

  const artifactResult = await client.query<{
    artifact_id: string;
    kind: "bundle" | "asset-pack" | "asset";
    sha256: string;
    size: string;
    content_type: string;
    storage_key: string;
  }>(
    `SELECT artifact.artifact_id, release_artifact.kind, artifact.sha256,
            artifact.size::text, artifact.content_type, artifact.storage_key
     FROM release_artifacts AS release_artifact
     JOIN artifacts AS artifact
       ON artifact.organization_id = release_artifact.organization_id
      AND artifact.id = release_artifact.artifact_id
     WHERE release_artifact.organization_id = $1
       AND release_artifact.release_id = $2
     ORDER BY artifact.artifact_id`,
    [organizationId, deployment.release_internal_id],
  );
  if (artifactResult.rows.length === 0) {
    return clientApiError({ statusCode: 409, code: "RELEASE_NOT_READY", message: "The release has no validated artifacts." });
  }

  const distributionProfile = DistributionProfileSchema.parse(deployment.distribution_profile);
  const changeClass = ChangeClassSchema.parse(deployment.change_class);
  if (["native", "permission", "sdk"].includes(changeClass)) {
    return clientApiError({ statusCode: 409, code: "POLICY_REJECTED", message: "Native, permission and SDK changes cannot be delivered through OTA." });
  }
  let policyApproval: { approvalId?: string; policyVersion?: string } = {};
  if (distributionProfile !== "internal") {
    if (!dependencies.distributionPolicyEvaluator) {
      return clientApiError({ statusCode: 503, code: "DISTRIBUTION_POLICY_UNAVAILABLE", message: "Public store policy evaluation is not configured." });
    }
    let decision;
    try {
      decision = await dependencies.distributionPolicyEvaluator.evaluate({
        applicationPublicId: application.public_id,
        applicationIdentifier: appPlatform.application_identifier,
        platform: input.platform,
        environment: input.environment,
        distributionProfile,
        changeClass,
        runtimeFingerprint: deployment.runtime_fingerprint,
        bundleFormat: deployment.bundle_format,
        artifacts: artifactResult.rows.map((artifact) => ({
          artifactId: artifact.artifact_id,
          sha256: artifact.sha256,
          kind: artifact.kind,
          size: Number(artifact.size),
        })),
      });
    } catch {
      return clientApiError({ statusCode: 503, code: "DISTRIBUTION_POLICY_UNAVAILABLE", message: "The distribution policy evaluator is unavailable." });
    }
    if (!decision.approved) {
      return clientApiError({ statusCode: 409, code: "POLICY_REJECTED", message: "The distribution policy rejected this deployment." });
    }
    if (!decision.approvalId || !decision.policyVersion) {
      return clientApiError({ statusCode: 503, code: "DISTRIBUTION_POLICY_UNAVAILABLE", message: "The policy evaluator did not return a versioned approval." });
    }
    policyApproval = { approvalId: decision.approvalId, policyVersion: decision.policyVersion };
  }

  if (!dependencies.signer || !dependencies.artifactStorage) {
    return clientApiError({ statusCode: 503, code: "SERVICE_UNAVAILABLE", message: "Release signing and artifact delivery are not configured." });
  }

  try {
    const keyId = await dependencies.signer.getActiveKeyId();
    const manifest = SignedReleaseManifestSchema.parse(deployment.manifest);
    if (manifest.signature.keyId !== manifest.keyId || manifest.releaseId !== deployment.release_id ||
        manifest.application.publicId !== application.public_id || manifest.application.platform !== input.platform ||
        manifest.runtime.fingerprint !== deployment.runtime_fingerprint || manifest.runtime.bundleFormat !== deployment.bundle_format ||
        manifest.runtime.frameworkId !== deployment.framework_id || manifest.artifacts.length !== artifactResult.rows.length ||
        manifest.artifacts.some((artifact, i) => {
          const row = artifactResult.rows[i]!;
          return artifact.artifactId !== row.artifact_id || artifact.sha256 !== row.sha256 || artifact.size !== Number(row.size) ||
            artifact.kind !== row.kind || artifact.contentType !== row.content_type || artifact.path !== row.storage_key;
        })) throw new Error("Stored manifest does not match the immutable release.");

    const envelopePayload = DeploymentEnvelopeSchema.parse({
      schemaVersion: 1,
      deploymentId: deployment.deployment_id,
      applicationPublicId: application.public_id,
      platform: input.platform,
      environment: input.environment,
      channel: input.channel,
      sequence: Number(deployment.sequence),
      releaseId: deployment.release_id,
      runtimeFingerprint: deployment.runtime_fingerprint,
      rollout: {
        id: deployment.rollout_id,
        percentage: deployment.rollout_percentage,
        paused: deployment.rollout_paused,
      },
      policy: { distributionProfile, changeClass, ...policyApproval },
      issuedAt: deployment.issued_at.toISOString(),
      expiresAt: deployment.expires_at.toISOString(),
      keyId,
    });
    if (!Number.isSafeInteger(envelopePayload.sequence)) throw new Error("Deployment sequence exceeds the protocol limit.");
    const envelopeSignature = DetachedSignatureSchema.parse(await dependencies.signer.sign(envelopePayload, keyId));
    if (envelopeSignature.algorithm !== "Ed25519" || envelopeSignature.keyId !== keyId) {
      throw new Error("Signer returned a mismatched signature envelope.");
    }

    const downloadTtl = Math.min(300, Math.floor((deployment.expires_at.getTime() - Date.now()) / 1000));
    if (downloadTtl <= 0) return { kind: "ok" as const, body: { status: "no-update" as const } };
    const artifacts = await Promise.all(
      artifactResult.rows.map(async (artifact) => {
        const signedUrl = await dependencies.artifactStorage!.createDownloadUrl({
          storageKey: artifact.storage_key,
          sha256: artifact.sha256,
          size: Number(artifact.size),
        }, downloadTtl);
        const expiresAt = Date.parse(signedUrl.expiresAt);
        const now = Date.now();
        if (
          !Number.isFinite(expiresAt) ||
          expiresAt <= now ||
          expiresAt > now + 5 * 60 * 1000 ||
          expiresAt > deployment.expires_at.getTime() ||
          !isAllowedDownloadUrl(signedUrl.url)
        ) {
          throw new Error("Artifact storage returned an invalid or non-short-lived URL.");
        }
        return { artifactId: artifact.artifact_id, url: signedUrl.url, expiresAt: signedUrl.expiresAt };
      }),
    );

    const body = UpdateCheckResponseSchema.parse({
      status: "update",
      deployment: { ...envelopePayload, signature: envelopeSignature },
      release: manifest,
      artifacts,
    });
    return { kind: "ok" as const, body };
  } catch (error) {
    return clientApiError({
      statusCode: 503,
      code: "SERVICE_UNAVAILABLE",
      message: "The update could not be prepared safely.",
    });
  }
}

export async function buildServer(dependencies: ServerDependencies): Promise<FastifyInstance> {
  const app = Fastify({
    logger: dependencies.logger ?? true,
    bodyLimit: 64 * 1024,
    ajv: { customOptions: { removeAdditional: false } },
  });
  const rateLimiter = dependencies.rateLimiter ?? new PostgresRateLimiter(dependencies.attestationPool);
  registerAdminTransactionLifecycle(app);
  // Commit before emitting any successful HTTP response; onResponse is only a fallback.
  app.addHook("onSend", async (request, reply, payload) => {
    const context = request.adminContext;
    if (!context) return payload;
    request.adminContext = undefined;
    try {
      await context.client.query(reply.statusCode >= 400 ? "ROLLBACK" : "COMMIT");
    } catch (error) {
      await context.client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      context.client.release();
    }
    return payload;
  });

  await app.register(swagger, {
    openapi: {
      info: {
        title: "OTA Control Plane API",
        description: "Versioned administration and client update API for the self-hostable OTA platform.",
        version: "1.0.0",
      },
      servers: [{ url: "/" }],
      components: {
        securitySchemes: {
          bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "OTA admin token" },
        },
      },
    },
  });

  registerReleaseLifecycle(app, dependencies);
  registerAdminInstallations(app, dependencies);
  registerArtifactDownloadRoute(app, dependencies.artifactDownloads);

  app.get("/healthz", { schema: { hide: true } }, async () => ({ status: "ok" }));

  app.get("/readyz", { schema: { hide: true } }, async (_request, reply) => {
    const [adminReadiness, clientReadiness, attestationReadiness] = await Promise.all([
      databaseReadiness(dependencies.pool, "ota_admin"),
      databaseReadiness(dependencies.clientPool, "ota_client"),
      databaseReadiness(dependencies.attestationPool, "ota_attestation"),
    ]);
    if (!adminReadiness.ready || !clientReadiness.ready || !attestationReadiness.ready) {
      return reply.code(503).send({
        status: "not-ready",
        reason: !adminReadiness.ready
          ? `admin: ${adminReadiness.reason}`
          : !clientReadiness.ready
            ? `client: ${clientReadiness.reason}`
            : `attestation: ${attestationReadiness.reason}`,
      });
    }
    return { status: "ready" };
  });

  app.get("/openapi.json", { schema: { hide: true } }, async () => app.swagger());

  app.get(
    "/api/v1/admin/projects",
    {
      preHandler: adminScopePreHandler(dependencies.pool, ["ota.read"]),
      schema: {
        tags: ["admin"],
        summary: "List projects in the authenticated organization",
        security: [{ bearerAuth: [] }],
        querystring: {
          type: "object",
          additionalProperties: false,
          properties: {
            limit: { type: "integer", minimum: 1, maximum: 100, default: 50 },
            cursor: { type: "string", maxLength: 512 },
          },
        },
      },
    },
    async (request, reply) => {
      const context = request.adminContext!;
      const query = request.query as { limit?: number; cursor?: string };
      const limit = query.limit ?? 50;
      const cursor = decodeCursor(query.cursor);
      if (cursor === false) return sendError(reply, 400, "INVALID_CURSOR", "The pagination cursor is invalid.");

      const result = await context.client.query<{
        id: string;
        name: string;
        slug: string;
        created_at: Date;
      }>(
        `SELECT id, name, slug, created_at
         FROM projects
         WHERE organization_id = $1
           AND ($2::uuid IS NULL OR id = $2)
           AND ($3::timestamptz IS NULL OR (created_at, id) < ($3::timestamptz, $4::uuid))
         ORDER BY created_at DESC, id DESC
         LIMIT $5`,
        [context.organizationId, context.projectId, cursor?.createdAt ?? null, cursor?.id ?? null, limit + 1],
      );
      const hasMore = result.rows.length > limit;
      const rows = result.rows.slice(0, limit);
      return {
        data: rows.map((row) => ({ id: row.id, name: row.name, slug: row.slug, createdAt: row.created_at.toISOString() })),
        nextCursor: hasMore && rows.length > 0 ? encodeCursor({ createdAt: rows.at(-1)!.created_at.toISOString(), id: rows.at(-1)!.id }) : null,
      };
    },
  );

  app.post(
    "/api/v1/admin/projects",
    {
      preHandler: adminScopePreHandler(dependencies.pool, ["ota.apps.manage"]),
      schema: {
        tags: ["admin"],
        summary: "Create a project",
        security: [{ bearerAuth: [] }],
        body: CreateProjectSchema,
      },
    },
    async (request, reply) => {
      const context = request.adminContext!;
      if (context.projectId) return sendError(reply, 403, "PROJECT_SCOPE_DENIED", "A project-scoped token cannot create projects.");
      const body = request.body as { name: string; slug: string };
      const id = randomUUID();
      try {
        const result = await context.client.query<{ id: string; name: string; slug: string; created_at: Date }>(
          `INSERT INTO projects (id, organization_id, name, slug)
           VALUES ($1, $2, $3, $4)
           RETURNING id, name, slug, created_at`,
          [id, context.organizationId, body.name, body.slug],
        );
        await writeAuditEvent(context.client, {
          organizationId: context.organizationId,
          tokenId: context.tokenId,
          action: "project.created",
          resourceType: "project",
          resourceId: id,
          metadata: { slug: body.slug },
        });
        const project = result.rows[0]!;
        return reply.code(201).send({
          id: project.id,
          name: project.name,
          slug: project.slug,
          createdAt: project.created_at.toISOString(),
        });
      } catch (error) {
        return mapDatabaseConflict(error, reply);
      }
    },
  );

  app.get(
    "/api/v1/admin/applications",
    {
      preHandler: adminScopePreHandler(dependencies.pool, ["ota.read"]),
      schema: {
        tags: ["admin"],
        summary: "List applications in the authenticated organization",
        security: [{ bearerAuth: [] }],
        querystring: {
          type: "object",
          additionalProperties: false,
          properties: {
            limit: { type: "integer", minimum: 1, maximum: 100, default: 50 },
            cursor: { type: "string", maxLength: 512 },
          },
        },
      },
    },
    async (request, reply) => {
      const context = request.adminContext!;
      const query = request.query as { limit?: number; cursor?: string };
      const limit = query.limit ?? 50;
      const cursor = decodeCursor(query.cursor);
      if (cursor === false) return sendError(reply, 400, "INVALID_CURSOR", "The pagination cursor is invalid.");
      const result = await context.client.query<{
        id: string;
        project_id: string;
        public_id: string;
        name: string;
        slug: string;
        created_at: Date;
        platforms: Platform[];
      }>(
        `SELECT application.id, application.project_id, application.public_id,
                application.name, application.slug, application.created_at,
                COALESCE(array_agg(platform.platform ORDER BY platform.platform)
                  FILTER (WHERE platform.platform IS NOT NULL), ARRAY[]::text[]) AS platforms
         FROM applications AS application
         LEFT JOIN app_platforms AS platform
           ON platform.organization_id = application.organization_id
          AND platform.application_id = application.id
         WHERE application.organization_id = $1
           AND ($2::uuid IS NULL OR application.project_id = $2)
           AND ($3::timestamptz IS NULL OR (application.created_at, application.id) < ($3::timestamptz, $4::uuid))
         GROUP BY application.id
         ORDER BY application.created_at DESC, application.id DESC
         LIMIT $5`,
        [context.organizationId, context.projectId, cursor?.createdAt ?? null, cursor?.id ?? null, limit + 1],
      );
      const hasMore = result.rows.length > limit;
      const rows = result.rows.slice(0, limit);
      return {
        data: rows.map((row) => ({
          id: row.id,
          projectId: row.project_id,
          publicId: row.public_id,
          name: row.name,
          slug: row.slug,
          platforms: row.platforms,
          createdAt: row.created_at.toISOString(),
        })),
        nextCursor: hasMore && rows.length > 0 ? encodeCursor({ createdAt: rows.at(-1)!.created_at.toISOString(), id: rows.at(-1)!.id }) : null,
      };
    },
  );

  app.post(
    "/api/v1/admin/applications",
    {
      preHandler: adminScopePreHandler(dependencies.pool, ["ota.apps.manage"]),
      schema: {
        tags: ["admin"],
        summary: "Create an application and its default environments and channels",
        security: [{ bearerAuth: [] }],
        body: CreateApplicationSchema,
      },
    },
    async (request, reply) => {
      const context = request.adminContext!;
      const body = request.body as {
        projectId: string;
        name: string;
        slug: string;
        platforms: Array<{
          platform: Platform;
          applicationIdentifier: string;
          attestationConfig: { teamId?: string; appAttestEnvironment?: "development" | "production"; signingCertificateSha256?: string; attestationMode?: "required" | "optional" };
        }>;
      };
      const requestedPlatforms = body.platforms.map((entry) => entry.platform);
      if (new Set(requestedPlatforms).size !== requestedPlatforms.length) {
        return sendError(reply, 400, "VALIDATION_ERROR", "Each application platform can be configured only once.");
      }
      for (const platform of body.platforms) {
        const config = platform.attestationConfig;
        if (
          (platform.platform === "ios" && (!config.teamId || !config.appAttestEnvironment || config.signingCertificateSha256)) ||
          (platform.platform === "android" && (!config.signingCertificateSha256 || config.teamId || config.appAttestEnvironment))
        ) {
          return sendError(reply, 400, "VALIDATION_ERROR", "Each platform requires its matching App Attest or Play Integrity identity configuration.");
        }
      }
      if (context.projectId && context.projectId !== body.projectId) {
        return sendError(reply, 404, "PROJECT_UNKNOWN", "Project is unknown.");
      }
      const project = await context.client.query(
        "SELECT id FROM projects WHERE organization_id = $1 AND id = $2",
        [context.organizationId, body.projectId],
      );
      if (project.rowCount === 0) return sendError(reply, 404, "PROJECT_UNKNOWN", "Project is unknown.");

      const id = randomUUID();
      const publicId = `app_pub_${randomBytes(18).toString("base64url")}`;
      try {
        const result = await context.client.query<{ created_at: Date }>(
          `INSERT INTO applications (id, organization_id, project_id, public_id, name, slug)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING created_at`,
          [id, context.organizationId, body.projectId, publicId, body.name, body.slug],
        );
        await context.client.query(
          `INSERT INTO public_app_index (public_id, organization_id, application_id)
           VALUES ($1, $2, $3)`,
          [publicId, context.organizationId, id],
        );

        const appPlatformIds = new Map<Platform, string>();
        for (const platform of body.platforms) {
          const appPlatformId = randomUUID();
          appPlatformIds.set(platform.platform, appPlatformId);
          await context.client.query(
            `INSERT INTO app_platforms
              (id, organization_id, application_id, platform, application_identifier, attestation_config)
             VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
            [appPlatformId, context.organizationId, id, platform.platform, platform.applicationIdentifier, JSON.stringify(platform.attestationConfig)],
          );
        }

        const environmentIds = new Map<string, string>();
        for (const environmentName of ["development", "staging", "production"]) {
          const environmentId = randomUUID();
          environmentIds.set(environmentName, environmentId);
          await context.client.query(
            `INSERT INTO environments (id, organization_id, application_id, name)
             VALUES ($1, $2, $3, $4)`,
            [environmentId, context.organizationId, id, environmentName],
          );
        }

        for (const [platform, appPlatformId] of appPlatformIds) {
          for (const [environmentName, environmentId] of environmentIds) {
            await context.client.query(
              `INSERT INTO channels (id, organization_id, application_id, app_platform_id, environment_id, name)
               VALUES ($1, $2, $3, $4, $5, $6)`,
              [randomUUID(), context.organizationId, id, appPlatformId, environmentId, environmentName],
            );
          }
        }

        await writeAuditEvent(context.client, {
          organizationId: context.organizationId,
          tokenId: context.tokenId,
          action: "application.created",
          resourceType: "application",
          resourceId: id,
          metadata: { projectId: body.projectId, platforms: body.platforms.map((entry) => ({ platform: entry.platform, applicationIdentifier: entry.applicationIdentifier })), slug: body.slug },
        });
        return reply.code(201).send({
          id,
          projectId: body.projectId,
          publicId,
          name: body.name,
          slug: body.slug,
          platforms: requestedPlatforms,
          createdAt: result.rows[0]!.created_at.toISOString(),
        });
      } catch (error) {
        return mapDatabaseConflict(error, reply);
      }
    },
  );

  app.post(
    "/api/v1/admin/applications/:applicationId/runtimes",
    {
      preHandler: adminScopePreHandler(dependencies.pool, ["ota.apps.manage"]),
      schema: {
        tags: ["admin"],
        summary: "Register an immutable runtime profile for an application platform",
        security: [{ bearerAuth: [] }],
        params: { type: "object", additionalProperties: false, required: ["applicationId"], properties: { applicationId: { type: "string", format: "uuid" } } },
        body: CreateRuntimeSchema,
      },
    },
    async (request, reply) => {
      const context = request.adminContext!;
      const params = request.params as { applicationId: string };
      const body = request.body as { descriptor: Record<string, unknown> };
      const scopedApplication = await context.client.query(
        `SELECT id FROM applications
         WHERE organization_id = $1 AND id = $2
           AND ($3::uuid IS NULL OR project_id = $3)`,
        [context.organizationId, params.applicationId, context.projectId],
      );
      if (scopedApplication.rowCount === 0) return sendError(reply, 404, "APPLICATION_UNKNOWN", "Application is unknown.");
      if (!dependencies.runtimeDescriptorVerifier) {
        return sendError(reply, 503, "RUNTIME_DESCRIPTOR_VERIFICATION_UNAVAILABLE", "Trusted runtime descriptor verification is not configured.");
      }
      let verified: VerifiedRuntimeDescriptor;
      let runtimeFingerprint: `sha256:${string}`;
      try {
        verified = await dependencies.runtimeDescriptorVerifier.verifyAndFingerprint(body.descriptor);
        if (verified.applicationId !== params.applicationId || verified.schemaVersion !== 1) {
          return sendError(reply, 422, "RUNTIME_DESCRIPTOR_INVALID", "The signed runtime descriptor targets another application or schema version.");
        }
        runtimeFingerprint = computeRuntimeDescriptorFingerprint(verified.descriptor);
        if (runtimeFingerprint !== verified.fingerprint) {
          return sendError(reply, 422, "RUNTIME_DESCRIPTOR_INVALID", "The runtime descriptor fingerprint does not match its canonical bytes.");
        }
        RuntimeDescriptorSchema.parse({
          fingerprint: runtimeFingerprint,
          bundleFormat: verified.bundleFormat,
          frameworkId: verified.frameworkId,
        });
      } catch {
        return sendError(reply, 422, "RUNTIME_DESCRIPTOR_INVALID", "The runtime descriptor could not be verified.");
      }
      const platform = await context.client.query<{ id: string; application_identifier: string; attestation_config: { teamId?: string; appAttestEnvironment?: string; signingCertificateSha256?: string } }>(
        `SELECT platform.id, platform.application_identifier, platform.attestation_config
         FROM app_platforms AS platform
         JOIN applications AS application
           ON application.organization_id = platform.organization_id
          AND application.id = platform.application_id
         WHERE platform.organization_id = $1
           AND platform.application_id = $2
           AND platform.platform = $3
           AND ($4::uuid IS NULL OR application.project_id = $4)`,
        [context.organizationId, params.applicationId, verified.platform, context.projectId],
      );
      if (platform.rowCount === 0) return sendError(reply, 404, "APPLICATION_PLATFORM_UNKNOWN", "Application platform is unknown.");
      const identity = platform.rows[0]!;
      const descriptor = verified.descriptor as { application?: { id?: string; bundleIdentifier?: string }; nativeBuild?: { signing?: { profile?: string; teamId?: string; packageName?: string; certificateSha256?: string } } };
      const signing = descriptor.nativeBuild?.signing;
      if (descriptor.application?.id !== params.applicationId || descriptor.application.bundleIdentifier !== identity.application_identifier ||
          !signing || (verified.platform === "ios" && (signing.teamId !== identity.attestation_config.teamId || signing.profile !== identity.attestation_config.appAttestEnvironment)) ||
          (verified.platform === "android" && (signing.packageName !== identity.application_identifier || signing.certificateSha256 !== `sha256:${identity.attestation_config.signingCertificateSha256}`))) {
        return sendError(reply, 422, "RUNTIME_IDENTITY_MISMATCH", "The runtime build identity does not match the registered platform.");
      }

      const id = randomUUID();
      try {
        const result = await context.client.query<{ created_at: Date }>(
          `INSERT INTO runtime_profiles
            (id, organization_id, application_id, app_platform_id, fingerprint, bundle_format, framework_id, descriptor)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
           RETURNING created_at`,
          [id, context.organizationId, params.applicationId, platform.rows[0]!.id, runtimeFingerprint, verified.bundleFormat, verified.frameworkId, JSON.stringify(verified.descriptor)],
        );
        await writeAuditEvent(context.client, {
          organizationId: context.organizationId,
          tokenId: context.tokenId,
          action: "runtime_profile.created",
          resourceType: "runtime_profile",
          resourceId: id,
          metadata: { applicationId: params.applicationId, platform: verified.platform, fingerprint: runtimeFingerprint },
        });
        return reply.code(201).send({
          id,
          applicationId: params.applicationId,
          platform: verified.platform,
          fingerprint: runtimeFingerprint,
          bundleFormat: verified.bundleFormat,
          frameworkId: verified.frameworkId,
          descriptor: verified.descriptor,
          createdAt: result.rows[0]!.created_at.toISOString(),
        });
      } catch (error) {
        return mapDatabaseConflict(error, reply);
      }
    },
  );

  app.post(
    "/api/v1/client/attestation/register",
    {
      bodyLimit: 128 * 1024,
      schema: {
        tags: ["client"],
        summary: "Register a verified Apple App Attest key and receipt",
        body: {
          type: "object",
          additionalProperties: false,
          required: ["schemaVersion", "applicationPublicId", "platform", "installationId", "challengeId", "nonce", "keyId", "attestationObject"],
          properties: {
            schemaVersion: { const: 1 },
            applicationPublicId: { type: "string", pattern: "^app_pub_[A-Za-z0-9_-]{16,80}$" },
            platform: { const: "ios" },
            installationId: { type: "string", minLength: 16, maxLength: 128 },
            challengeId: { type: "string", format: "uuid" },
            nonce: { type: "string", pattern: "^[A-Za-z0-9_-]{43}$" },
            keyId: { type: "string", minLength: 8, maxLength: 255 },
            attestationObject: { type: "string", minLength: 1, maxLength: 65536 },
          },
        },
        response: {
          201: {
            type: "object",
            additionalProperties: false,
            required: ["schemaVersion", "applicationPublicId", "platform", "installationId", "keyId", "publicKeySha256", "registeredAt"],
            properties: {
              schemaVersion: { const: 1 },
              applicationPublicId: { type: "string" },
              platform: { const: "ios" },
              installationId: { type: "string" },
              keyId: { type: "string" },
              publicKeySha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
              registeredAt: { type: "string", format: "date-time" },
            },
          },
        },
      },
    },
    async (request, reply) => {
      const parsed = ClientAttestationRegistrationRequestSchema.safeParse(request.body);
      if (!parsed.success) return sendError(reply, 400, "VALIDATION_ERROR", "The App Attest registration payload is invalid.");
      const input = parsed.data;
      if (!await enforceRateLimit(rateLimiter, request, reply, "registration", 30, 60)) return;
      const verifier = dependencies.clientAttestationRegistrationVerifier;
      if (!verifier) {
        return sendError(reply, 503, "CLIENT_ATTESTATION_UNAVAILABLE", "Apple App Attest registration verification is not configured.");
      }
      const challengeError = await validateAttestationChallenge(dependencies.attestationPool, input.challengeId, input.nonce);
      if (challengeError) return sendError(reply, challengeError.statusCode, challengeError.code, challengeError.message);

      let registration: VerifiedClientAttestationRegistration;
      try {
        registration = await verifier.verifyRegistration({
          provider: "apple-app-attest",
          version: 1,
          keyId: input.keyId,
          attestationObject: input.attestationObject,
          nonce: input.nonce,
          applicationPublicId: input.applicationPublicId,
          platform: "ios",
          installationId: input.installationId,
        });
      } catch {
        return sendError(reply, 401, "CLIENT_ATTESTATION_INVALID", "The Apple App Attest registration could not be verified.");
      }
      if (
        registration.keyId !== input.keyId ||
        registration.platform !== "ios" ||
        registration.installationId !== input.installationId ||
        !registration.applicationIdentifier ||
        !registration.teamId ||
        !registration.appAttestEnvironment ||
        registration.initialCounter !== 0 ||
        registration.publicKey.byteLength === 0 ||
        registration.receipt.byteLength === 0
      ) {
        return sendError(reply, 401, "CLIENT_ATTESTATION_INVALID", "The Apple App Attest registration identity is invalid.");
      }

      const consumed = await dependencies.attestationPool.query(
        `UPDATE client_attestation_challenges SET consumed_at = now()
         WHERE id = $1 AND consumed_at IS NULL AND expires_at > now() RETURNING id`,
        [input.challengeId],
      );
      if (consumed.rowCount === 0) {
        return sendError(reply, 409, "CLIENT_ATTESTATION_REPLAY", "The registration challenge has already been used.");
      }

      const publicApplication = await dependencies.attestationPool.query<{ organization_id: string; application_id: string }>(
        `SELECT organization_id, application_id FROM public_app_index WHERE public_id = $1`,
        [input.applicationPublicId],
      );
      const publicRecord = publicApplication.rows[0];
      if (!publicRecord) return sendError(reply, 404, "APP_UNKNOWN", "Application is unknown.");

      try {
        const created = await withTenantTransaction(dependencies.attestationPool, publicRecord.organization_id, async (client) => {
          const platformResult = await client.query<{ id: string; application_identifier: string; attestation_config: Record<string, unknown> }>(
            `SELECT id, application_identifier, attestation_config FROM app_platforms
             WHERE organization_id = $1 AND application_id = $2 AND platform = 'ios'`,
            [publicRecord.organization_id, publicRecord.application_id],
          );
          const platform = platformResult.rows[0];
          if (!platform) throw new Error("APPLICATION_PLATFORM_UNKNOWN");
          const config = platform.attestation_config ?? {};
          if (!config.teamId || !config.appAttestEnvironment) throw new Error("APP_ATTEST_IDENTITY_NOT_CONFIGURED");
          if (registration.applicationIdentifier !== platform.application_identifier || registration.teamId !== config.teamId || registration.appAttestEnvironment !== config.appAttestEnvironment) {
            throw new Error("APP_ATTEST_IDENTITY_MISMATCH");
          }

          const keyRecordId = randomUUID();
          const publicKey = Buffer.from(registration.publicKey);
          const receipt = Buffer.from(registration.receipt);
          const publicKeySha256 = hashBytes(publicKey).sha256;
          const result = await client.query<{ created_at: Date }>(
            `INSERT INTO client_attestation_keys
              (id, organization_id, application_id, app_platform_id, platform, installation_id, key_id,
               application_identifier, team_id, app_attest_environment, public_key, public_key_sha256,
               receipt, risk_metadata, assertion_counter)
             VALUES ($1, $2, $3, $4, 'ios', $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, 0)
             RETURNING created_at`,
            [
              keyRecordId, publicRecord.organization_id, publicRecord.application_id, platform.id,
              input.installationId, input.keyId, registration.applicationIdentifier, registration.teamId,
              registration.appAttestEnvironment, publicKey, publicKeySha256, receipt, JSON.stringify(registration.riskMetadata),
            ],
          );
          await client.query(
            `INSERT INTO client_attestation_key_index
              (application_public_id, platform, installation_id, key_id, organization_id, application_id, attestation_key_record_id)
             VALUES ($1, 'ios', $2, $3, $4, $5, $6)`,
            [input.applicationPublicId, input.installationId, input.keyId, publicRecord.organization_id, publicRecord.application_id, keyRecordId],
          );
          await writeAuditEvent(client, {
            organizationId: publicRecord.organization_id,
            actorType: "system",
            action: "client_attestation.registered",
            resourceType: "client_attestation_key",
            resourceId: keyRecordId,
            metadata: { platform: "ios", keyId: input.keyId, publicKeySha256, appAttestEnvironment: registration.appAttestEnvironment },
          });
          return { publicKeySha256, registeredAt: result.rows[0]!.created_at.toISOString() };
        });
        const response = ClientAttestationRegistrationResponseSchema.parse({
          schemaVersion: 1,
          applicationPublicId: input.applicationPublicId,
          platform: "ios",
          installationId: input.installationId,
          keyId: input.keyId,
          publicKeySha256: created.publicKeySha256,
          registeredAt: created.registeredAt,
        });
        return reply.code(201).send(response);
      } catch (error) {
        if (error instanceof Error && error.message === "APPLICATION_PLATFORM_UNKNOWN") {
          return sendError(reply, 409, "PLATFORM_UNSUPPORTED", "The application does not support iOS.");
        }
        if (error instanceof Error && error.message === "APP_ATTEST_IDENTITY_NOT_CONFIGURED") {
          return sendError(reply, 503, "CLIENT_ATTESTATION_UNAVAILABLE", "The application App Attest identity is not configured.");
        }
        if (error instanceof Error && error.message === "APP_ATTEST_IDENTITY_MISMATCH") {
          return sendError(reply, 401, "CLIENT_ATTESTATION_INVALID", "The App Attest identity does not match this application.");
        }
        return mapDatabaseConflict(error, reply);
      }
    },
  );

  app.post(
    "/api/v1/client/attestation-challenge",
    {
      schema: {
        tags: ["client"],
        summary: "Issue a one-time nonce for native client attestation",
        body: { type: "object", additionalProperties: false, properties: {} },
        response: { 201: { type: "object", additionalProperties: false, required: ["schemaVersion", "challengeId", "nonce", "expiresAt"], properties: { schemaVersion: { const: 1 }, challengeId: { type: "string", format: "uuid" }, nonce: { type: "string" }, expiresAt: { type: "string", format: "date-time" } } } },
      },
    },
    async (request, reply) => {
      if (!await enforceRateLimit(rateLimiter, request, reply, "challenge", 180, 60)) return;
      if (!dependencies.clientAttestationVerifier && !dependencies.clientAttestationRegistrationVerifier) {
        return sendError(reply, 503, "CLIENT_ATTESTATION_UNAVAILABLE", "Native client attestation verification is not configured.");
      }
      await dependencies.attestationPool.query(
        `DELETE FROM client_attestation_challenges
         WHERE expires_at <= now() OR consumed_at < now() - interval '5 minutes'`,
      );
      const challengeId = randomUUID();
      const nonce = randomBytes(32).toString("base64url");
      const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
      await dependencies.attestationPool.query(
        `INSERT INTO client_attestation_challenges (id, nonce_hash, expires_at)
         VALUES ($1, $2, $3)`,
        [challengeId, hashAttestationNonce(nonce), expiresAt],
      );
      const response = AttestationChallengeResponseSchema.parse({ schemaVersion: 1, challengeId, nonce, expiresAt });
      return reply.code(201).send(response);
    },
  );

  app.post(
    "/api/v1/client/update-check",
    {
      bodyLimit: 128 * 1024,
      schema: {
        tags: ["client"],
        summary: "Check for a compatible OTA deployment",
        body: UpdateCheckJsonSchema,
        response: {
          200: {
            oneOf: [
              { type: "object", additionalProperties: false, required: ["status"], properties: { status: { const: "no-update" } } },
              { type: "object", additionalProperties: false, required: ["status", "deployment", "release", "artifacts"], properties: { status: { const: "update" }, deployment: { type: "object", additionalProperties: true }, release: { type: "object", additionalProperties: true }, artifacts: { type: "array", items: { type: "object", additionalProperties: true } } } },
            ],
          },
        },
      },
    },
    async (request, reply) => {
      const parsed = UpdateCheckRequestSchema.safeParse(request.body);
      if (!parsed.success) return sendError(reply, 400, "VALIDATION_ERROR", "The update-check payload is invalid.");
      const input = parsed.data;
      if (!await enforceRateLimit(rateLimiter, request, reply, "update-check", 180, 60)) return;
      const localBypass = isLocalDevelopmentBypass(request.ip, input.environment) ||
        (!input.attestation && await allowsUnattestedClient(dependencies.clientPool, input.applicationPublicId, input.platform));
      let verifiedAttestation: (VerifiedClientAttestation & { organizationId?: string; applicationId?: string }) | undefined;
      if (!localBypass) {
        if (!dependencies.clientAttestationVerifier) {
          return sendError(reply, 503, "CLIENT_ATTESTATION_UNAVAILABLE", "Native client attestation verification is not configured.");
        }
        if (!input.attestation) {
          return sendError(reply, 401, "CLIENT_ATTESTATION_REQUIRED", "A valid native client attestation is required.");
        }
        const verification = await verifyClientAttestation(
          dependencies.attestationPool,
          input,
          input.attestation,
          computeUpdateCheckRequestHash(input, input.attestation.nonce),
          dependencies.clientAttestationVerifier,
        );
        if ("statusCode" in verification) {
          return sendError(reply, verification.statusCode, verification.code, verification.message);
        }
        verifiedAttestation = verification;
      }

      // The provider assertion and request binding are verified before this public-ID lookup.
      const publicApplication = await dependencies.clientPool.query<{ organization_id: string; application_id: string }>(
        `SELECT organization_id, application_id
         FROM public_app_index
         WHERE public_id = $1`,
        [input.applicationPublicId],
      );
      const publicRecord = publicApplication.rows[0];
      if (!publicRecord) return sendError(reply, 404, "APP_UNKNOWN", "Application is unknown.");
      if (
        verifiedAttestation?.organizationId &&
        (verifiedAttestation.organizationId !== publicRecord.organization_id || verifiedAttestation.applicationId !== publicRecord.application_id)
      ) {
        return sendError(reply, 401, "CLIENT_ATTESTATION_INVALID", "The registered App Attest key is not bound to this public application ID.");
      }

      const result = await withTenantTransaction(dependencies.clientPool, publicRecord.organization_id, async (client) => {
        let assertionCounter: number | undefined;
        let attestationKeyId: string | undefined;
        if (verifiedAttestation) {
          const identity = await verifyApplicationPlatformIdentity(
            client,
            publicRecord.organization_id,
            publicRecord.application_id,
            input,
            verifiedAttestation,
          );
          if ("statusCode" in identity) return clientApiError(identity);
          assertionCounter = identity.assertionCounter;
          attestationKeyId = identity.attestationKeyId;
        }
        const response = await buildUpdateResponse(
          client,
          publicRecord.organization_id,
          publicRecord.application_id,
          input,
          dependencies,
          assertionCounter,
          attestationKeyId,
        );
        if (response.kind === "ok") {
          await recordDelivery(client, publicRecord.organization_id, publicRecord.application_id, input.installationId, response.body);
        }
        return response;
      });
      if (result.kind === "error") {
        return sendError(reply, result.error.statusCode, result.error.code, result.error.message);
      }
      return reply.code(200).send(result.body);
    },
  );

  app.post("/api/v1/client/events", {
    bodyLimit: 128 * 1024,
    schema: {
      tags: ["client"],
      summary: "Ingest an attested and idempotent client lifecycle batch",
      body: {
        type: "object", additionalProperties: false,
        required: ["schemaVersion", "applicationPublicId", "platform", "installationId", "events"],
        properties: {
          schemaVersion: { const: 1 },
          applicationPublicId: { type: "string" },
          platform: { enum: ["ios", "android"] },
          installationId: { type: "string" },
          events: { type: "array", minItems: 1, maxItems: 100, items: { type: "object", additionalProperties: true } },
          attestation: { type: "object", additionalProperties: true },
        },
      },
    },
  }, async (request, reply) => {
    const parsed = ClientEventsBatchRequestSchema.safeParse(request.body);
    if (!parsed.success) return sendError(reply, 400, "VALIDATION_ERROR", "The event batch is invalid.");
    const input = parsed.data;
    if (!await enforceRateLimit(rateLimiter, request, reply, "events", 180, 60)) return;
    let verification: (VerifiedClientAttestation & { organizationId?: string; applicationId?: string }) | undefined;
    if (input.attestation) {
      const verifier = dependencies.clientAttestationVerifier;
      if (!verifier) return sendError(reply, 503, "CLIENT_ATTESTATION_UNAVAILABLE", "Native client attestation verification is not configured.");
      const verified = await verifyClientAttestation(
        dependencies.attestationPool, input, input.attestation,
        computeClientEventsRequestHash(input, input.attestation.nonce), verifier,
      );
      if ("statusCode" in verified) return sendError(reply, verified.statusCode, verified.code, verified.message);
      verification = verified;
    } else if (!await allowsUnattestedClient(dependencies.clientPool, input.applicationPublicId, input.platform)) {
      return sendError(reply, 401, "CLIENT_ATTESTATION_REQUIRED", "A valid native client attestation is required.");
    }
    const lookup = await dependencies.clientPool.query<{ organization_id: string; application_id: string }>(
      "SELECT organization_id, application_id FROM public_app_index WHERE public_id = $1",
      [input.applicationPublicId],
    );
    const record = lookup.rows[0];
    if (!record) return sendError(reply, 404, "APP_UNKNOWN", "Application is unknown.");
    if (verification?.organizationId &&
      (verification.organizationId !== record.organization_id || verification.applicationId !== record.application_id)) {
      return sendError(reply, 401, "CLIENT_ATTESTATION_INVALID", "The attestation is not bound to this application.");
    }
    try {
      const response = await withTenantTransaction(dependencies.clientPool, record.organization_id, async (client) => {
        const identity = verification
          ? await verifyApplicationPlatformIdentity(client, record.organization_id, record.application_id, input, verification)
          : {};
        if ("statusCode" in identity) throw new EventIngestionError(identity.code, identity.statusCode, identity.message);
        return ingestClientEvents(client, record.organization_id, record.application_id, input, identity);
      });
      return reply.code(200).send(ClientEventsBatchResponseSchema.parse(response));
    } catch (error) {
      if (error instanceof EventIngestionError) return sendError(reply, error.statusCode, error.code, error.message);
      throw error;
    }
  });

  app.setErrorHandler((error, request, reply) => {
    if (typeof error === "object" && error !== null && "statusCode" in error && error.statusCode === 413) {
      return sendError(reply, 413, "PAYLOAD_TOO_LARGE", "The request exceeds the permitted size.");
    }
    if (typeof error === "object" && error !== null && "validation" in error && error.validation) {
      return sendError(reply, 400, "VALIDATION_ERROR", "The request payload is invalid.");
    }
    request.log.error({ err: error }, "Control Plane request failed");
    return sendError(reply, 500, "INTERNAL_ERROR", "The request could not be completed.");
  });

  return app;
}

export type { ServerDependencies };
