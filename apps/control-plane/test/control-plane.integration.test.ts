import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { Pool, type PoolClient } from "pg";
import type { FastifyInstance } from "fastify";
import { hashBytes, signPayload, verifyPayload } from "@ota/security";
import { FileSystemArtifactStore } from "@ota/storage";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignedReleaseManifestSchema, ClientEventsBatchRequestSchema, type Deployment, type Release, type Artifact } from "@ota/protocol";
import { computeClientEventsRequestHash, computeUpdateCheckRequestHash, type ClientAttestationRegistrationVerifier, type ClientAttestationVerifier } from "../src/attestation.js";
import { applyMigrations } from "../src/migrations.js";
import { buildServer } from "../src/server.js";
import { createAdminBearer, hashAdminBearer } from "../src/auth.js";
import { withTenantTransaction } from "../src/db.js";

const integration = process.env.TEST_DATABASE_URL ? describe : describe.skip;
const fingerprintA = `sha256:${"a".repeat(64)}`;
const fingerprintB = `sha256:${"b".repeat(64)}`;
const fixtureSigningKey = generateKeyPairSync("ed25519");
const fixtureKeyId = "test-release-key";

interface AppFixture {
  id: string;
  publicId: string;
  platformId: string;
  channelId: string;
  developmentChannelId: string;
  runtimeProfileId: string;
  projectId: string;
  fingerprint: string;
  platform: "ios" | "android";
  applicationIdentifier: string;
  attestationConfig: Record<string, string | undefined>;
}

interface Fixtures {
  organizationA: string;
  organizationB: string;
  projectA: string;
  projectB: string;
  projectOtherTenant: string;
  appA: AppFixture;
  appB: AppFixture;
  appC: AppFixture;
  tokenA: string;
  tokenB: string;
  projectToken: string;
}

let pool: Pool;
let clientPool: Pool;
let attestationPool: Pool;
let fixturePool: Pool;
let tokenAdminPool: Pool;
let app: FastifyInstance;
let fixtures: Fixtures;

const fakeAttestationVerifier: ClientAttestationVerifier = {
  async verify(input) {
    const claims = JSON.parse(input.token) as {
      version: number;
      provider: string;
      applicationPublicId: string;
      applicationIdentifier: string;
      platform: "ios" | "android";
      installationId: string;
      requestHash: string;
      nonce: string;
      teamId?: string;
      appAttestEnvironment?: "development" | "production";
      attestationKeyId?: string;
      keyId?: string;
      publicKeySha256?: string;
      previousCounter?: number;
      signingCertificateSha256?: string;
      assertionCounter?: number;
    };
    if (
      claims.version !== input.version ||
      claims.provider !== input.provider ||
      claims.applicationPublicId !== input.applicationPublicId ||
      claims.platform !== input.platform ||
      claims.installationId !== input.installationId ||
      claims.requestHash !== input.requestHash ||
      claims.nonce !== input.nonce
    ) {
      throw new Error("Attestation proof binding mismatch");
    }
    if (input.platform === "ios") {
      if (
        !input.publicKey ||
        !input.receipt ||
        claims.keyId !== input.keyId ||
        claims.attestationKeyId !== input.keyId ||
        claims.publicKeySha256 !== hashBytes(input.publicKey).sha256 ||
        claims.previousCounter !== input.previousCounter ||
        !Number.isSafeInteger(claims.assertionCounter) ||
        claims.assertionCounter! <= input.previousCounter!
      ) {
        throw new Error("App Attest assertion does not match the registered key or counter");
      }
    }
    return {
      applicationIdentifier: claims.applicationIdentifier,
      platform: claims.platform,
      installationId: claims.installationId,
      requestHash: claims.requestHash,
      teamId: claims.teamId,
      appAttestEnvironment: claims.appAttestEnvironment,
      attestationKeyId: claims.attestationKeyId,
      keyId: claims.keyId,
      signingCertificateSha256: claims.signingCertificateSha256,
      assertionCounter: claims.assertionCounter,
    };
  },
};

const fakeAttestationRegistrationVerifier: ClientAttestationRegistrationVerifier = {
  async verifyRegistration(input) {
    if (input.attestationObject === "invalid-attestation") throw new Error("Invalid Apple attestation object");
    const application = [fixtures.appA, fixtures.appB].find((candidate) => candidate.publicId === input.applicationPublicId);
    if (!application) throw new Error("Unknown application in test attestation");
    return {
      keyId: input.attestationObject === "key-id-mismatch" ? "mismatched-attest-key-id" : input.keyId,
      applicationIdentifier: input.attestationObject === "identity-mismatch" ? "com.attacker.other" : application.applicationIdentifier,
      platform: "ios",
      installationId: input.installationId,
      teamId: application.attestationConfig.teamId!,
      appAttestEnvironment: application.attestationConfig.appAttestEnvironment as "development" | "production",
      publicKey: Buffer.from(`app-attest-public-key:${input.keyId}`),
      receipt: Buffer.from("verified-apple-app-attest-receipt"),
      riskMetadata: { assessment: "low", source: "integration-test" },
      initialCounter: 0,
    };
  },
};

async function seedApplication(
  client: PoolClient,
  organizationId: string,
  projectId: string,
  platform: "ios" | "android",
  fingerprint: string,
  suffix: string,
  attestationMode?: "optional",
): Promise<AppFixture> {
  const id = randomUUID();
  const publicId = `app_pub_${randomBytes(18).toString("base64url")}`;
  const platformId = randomUUID();
  const environmentId = randomUUID();
  const developmentEnvironmentId = randomUUID();
  const channelId = randomUUID();
  const developmentChannelId = randomUUID();
  const runtimeProfileId = randomUUID();
  const applicationIdentifier = `com.example.${suffix.toLowerCase()}.${platform}`;
  const attestationConfig = platform === "ios"
    ? { teamId: "TEAM123456", appAttestEnvironment: "development" }
    : { signingCertificateSha256: "d".repeat(64), ...(attestationMode ? { attestationMode } : {}) };

  await client.query(
    `INSERT INTO applications (id, organization_id, project_id, public_id, name, slug)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [id, organizationId, projectId, publicId, `App ${suffix}`, `app-${suffix}`],
  );
  await client.query(
    "INSERT INTO public_app_index (public_id, organization_id, application_id) VALUES ($1, $2, $3)",
    [publicId, organizationId, id],
  );
  await client.query(
    `INSERT INTO app_platforms
      (id, organization_id, application_id, platform, application_identifier, attestation_config)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
    [platformId, organizationId, id, platform, applicationIdentifier, JSON.stringify(attestationConfig)],
  );
  await client.query(
    "INSERT INTO environments (id, organization_id, application_id, name) VALUES ($1, $2, $3, 'production')",
    [environmentId, organizationId, id],
  );
  await client.query(
    `INSERT INTO channels (id, organization_id, application_id, app_platform_id, environment_id, name)
     VALUES ($1, $2, $3, $4, $5, 'production')`,
    [channelId, organizationId, id, platformId, environmentId],
  );
  await client.query(
    "INSERT INTO environments (id, organization_id, application_id, name) VALUES ($1, $2, $3, 'development')",
    [developmentEnvironmentId, organizationId, id],
  );
  await client.query(
    `INSERT INTO channels (id, organization_id, application_id, app_platform_id, environment_id, name)
     VALUES ($1, $2, $3, $4, $5, 'development')`,
    [developmentChannelId, organizationId, id, platformId, developmentEnvironmentId],
  );
  await client.query(
    `INSERT INTO runtime_profiles
      (id, organization_id, application_id, app_platform_id, fingerprint, bundle_format, framework_id)
     VALUES ($1, $2, $3, $4, $5, 'hermes-hbc-v1', $5)`,
    [runtimeProfileId, organizationId, id, platformId, fingerprint],
  );

  return { id, publicId, platformId, channelId, developmentChannelId, runtimeProfileId, projectId, fingerprint, platform, applicationIdentifier, attestationConfig };
}

async function seedRelease(
  client: PoolClient,
  organizationId: string,
  application: AppFixture,
  suffix: string,
) {
  const id = randomUUID();
  const releaseId = `rel_${randomBytes(12).toString("base64url")}`;
  await client.query(
    `INSERT INTO releases
      (id, organization_id, application_id, app_platform_id, runtime_profile_id, release_id, status, source_commit, build_id)
     VALUES ($1, $2, $3, $4, $5, $6, 'draft', 'commit-123', $7)`,
    [id, organizationId, application.id, application.platformId, application.runtimeProfileId, releaseId, `build-${suffix}`],
  );
  return { id, releaseId };
}

async function markReleaseReady(client: PoolClient, organizationId: string, applicationId: string, releaseId: string) {
  await client.query("UPDATE releases SET status = 'uploaded' WHERE organization_id = $1 AND application_id = $2 AND id = $3", [organizationId, applicationId, releaseId]);
  await client.query("UPDATE releases SET status = 'validating' WHERE organization_id = $1 AND application_id = $2 AND id = $3", [organizationId, applicationId, releaseId]);
  const row = (await client.query(`SELECT r.release_id,r.source_commit,r.build_id,r.created_at,a.public_id,p.platform,rt.fingerprint,rt.bundle_format,rt.framework_id FROM releases r JOIN applications a ON a.id=r.application_id AND a.organization_id=r.organization_id JOIN app_platforms p ON p.id=r.app_platform_id AND p.organization_id=r.organization_id JOIN runtime_profiles rt ON rt.id=r.runtime_profile_id AND rt.organization_id=r.organization_id WHERE r.organization_id=$1 AND r.id=$2`, [organizationId,releaseId])).rows[0]!;
  const artifactRows = (await client.query(`SELECT a.artifact_id,a.kind,a.sha256,a.size,a.content_type,a.storage_key FROM release_artifacts ra JOIN artifacts a ON a.id=ra.artifact_id AND a.organization_id=ra.organization_id WHERE ra.organization_id=$1 AND ra.release_id=$2 ORDER BY a.artifact_id`, [organizationId,releaseId])).rows;
  const payload = {schemaVersion:1,releaseId:row.release_id,application:{publicId:row.public_id,platform:row.platform},runtime:{fingerprint:row.fingerprint,bundleFormat:row.bundle_format,frameworkId:row.framework_id},artifacts:artifactRows.map(a=>({artifactId:a.artifact_id,kind:a.kind,sha256:a.sha256,size:Number(a.size),contentType:a.content_type,path:a.storage_key})),createdAt:row.created_at.toISOString(),source:{commit:row.source_commit,buildId:row.build_id},keyId:fixtureKeyId};
  const manifest = SignedReleaseManifestSchema.parse({...payload,signature:signPayload(payload,fixtureKeyId,fixtureSigningKey.privateKey)});
  await client.query(`INSERT INTO release_manifests (organization_id,application_id,release_id,manifest) VALUES ($1,$2,$3,$4::jsonb)`,[organizationId,applicationId,releaseId,JSON.stringify(manifest)]);
  await client.query("UPDATE releases SET status = 'ready' WHERE organization_id = $1 AND application_id = $2 AND id = $3", [organizationId, applicationId, releaseId]);
}

async function seedArtifact(
  client: PoolClient,
  organizationId: string,
  application: AppFixture,
  byte: string,
) {
  const id = randomUUID();
  const sha256 = byte.repeat(64);
  const artifactId = `sha256:${sha256}`;
  const storageKey = `sha256/${byte.repeat(2)}/${sha256}`;
  await client.query(
    `INSERT INTO artifacts
      (id, organization_id, application_id, artifact_id, sha256, kind, size, content_type, storage_key)
     VALUES ($1, $2, $3, $4, $5, 'bundle', 128, 'application/vnd.hermes.bytecode', $6)`,
    [id, organizationId, application.id, artifactId, sha256, storageKey],
  );
  return { id, artifactId, storageKey };
}

async function seedToken(
  client: PoolClient,
  organizationId: string,
  bearer: string,
  name: string,
  scopes: string[],
  projectId: string | null = null,
) {
  const tokenId = randomUUID();
  await client.query(
    `INSERT INTO api_tokens (id, organization_id, project_id, token_hash, name, scopes)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [tokenId, organizationId, projectId, hashAdminBearer(bearer), name, scopes],
  );
  await client.query(
    `INSERT INTO audit_events (id, organization_id, actor_type, action, resource_type, resource_id, metadata)
     VALUES ($1, $2, 'bootstrap', 'api_token.created', 'api_token', $3, $4::jsonb)`,
    [randomUUID(), organizationId, tokenId, JSON.stringify({ name, scopes, projectId })],
  );
}

function updateCheckBody(application: AppFixture, overrides: Record<string, unknown> = {}) {
  return {
    applicationPublicId: application.publicId,
    platform: application.platform,
    environment: "production",
    channel: "production",
    runtimeFingerprint: application.fingerprint,
    bundleFormat: "hermes-hbc-v1",
    installationId: `installation-${randomUUID()}`,
    ...overrides,
  };
}

async function attestedUpdateCheckBody(
  application: AppFixture,
  overrides: Record<string, unknown> = {},
  attestedApplication: AppFixture = application,
) {
  const installationId = typeof overrides.installationId === "string" ? overrides.installationId : `installation-${randomUUID()}`;
  const request = updateCheckBody(application, { ...overrides, installationId });
  const provider = request.platform === "ios" ? "apple-app-attest" : "google-play-integrity";
  let keyId: string | undefined;
  let publicKeySha256: string | undefined;
  if (request.platform === "ios") {
    const registered = await registerAppAttestKey(attestedApplication, installationId);
    keyId = registered.keyId;
    publicKeySha256 = registered.publicKeySha256;
  }
  const challengeResponse = await app.inject({
    method: "POST",
    url: "/api/v1/client/attestation-challenge",
    payload: {},
  });
  if (challengeResponse.statusCode !== 201) throw new Error(`Challenge issuance failed: ${challengeResponse.statusCode} ${challengeResponse.body}`);
  const challenge = challengeResponse.json<{ challengeId: string; nonce: string }>();
  const requestHash = computeUpdateCheckRequestHash(request as Parameters<typeof computeUpdateCheckRequestHash>[0], challenge.nonce);
  const token = JSON.stringify({
    version: 1,
    provider,
    applicationPublicId: request.applicationPublicId,
    applicationIdentifier: attestedApplication.applicationIdentifier,
    platform: request.platform,
    installationId,
    requestHash,
    nonce: challenge.nonce,
    ...attestedApplication.attestationConfig,
    ...(request.platform === "ios" ? { keyId, attestationKeyId: keyId, publicKeySha256, previousCounter: 0, assertionCounter: 1 } : {}),
  });
  return {
    ...request,
    attestation: { schemaVersion: 1, provider, challengeId: challenge.challengeId, nonce: challenge.nonce, token, ...(keyId ? { keyId } : {}) },
  };
}

async function issueAppAttestRegistration(application: AppFixture, installationId: string, attestationObject = "valid-attestation") {
  const challengeResponse = await app.inject({ method: "POST", url: "/api/v1/client/attestation-challenge", payload: {} });
  if (challengeResponse.statusCode !== 201) throw new Error(`Registration challenge issuance failed: ${challengeResponse.statusCode} ${challengeResponse.body}`);
  const challenge = challengeResponse.json<{ challengeId: string; nonce: string }>();
  const keyId = `attest-key-${randomUUID()}`;
  const response = await app.inject({
    method: "POST",
    url: "/api/v1/client/attestation/register",
    payload: {
      schemaVersion: 1,
      applicationPublicId: application.publicId,
      platform: "ios",
      installationId,
      challengeId: challenge.challengeId,
      nonce: challenge.nonce,
      keyId,
      attestationObject,
    },
  });
  return { response, keyId, publicKeySha256: hashBytes(Buffer.from(`app-attest-public-key:${keyId}`)).sha256 };
}

async function registerAppAttestKey(application: AppFixture, installationId: string, attestationObject = "valid-attestation") {
  const { response, keyId, publicKeySha256 } = await issueAppAttestRegistration(application, installationId, attestationObject);
  if (response.statusCode !== 201) throw new Error(`App Attest registration failed: ${response.statusCode} ${response.body}`);
  return { keyId, publicKeySha256 };
}

integration("Control Plane PostgreSQL integration", () => {
  beforeAll(async () => {
    if (!process.env.TEST_MIGRATOR_DATABASE_URL) {
      throw new Error("Set TEST_MIGRATOR_DATABASE_URL to the separate ota_migrator test connection; TEST_DATABASE_URL is runtime-only.");
    }
    if (!process.env.TEST_TOKEN_ADMIN_DATABASE_URL) {
      throw new Error("Set TEST_TOKEN_ADMIN_DATABASE_URL to the restricted ota_token_admin test connection.");
    }
    if (!process.env.TEST_CLIENT_DATABASE_URL) {
      throw new Error("Set TEST_CLIENT_DATABASE_URL to the restricted ota_client test connection.");
    }
    if (!process.env.TEST_ATTESTATION_DATABASE_URL) {
      throw new Error("Set TEST_ATTESTATION_DATABASE_URL to the restricted ota_attestation test connection.");
    }
    pool = new Pool({
      connectionString: process.env.TEST_DATABASE_URL!,
      options: "-c search_path=ota,public",
      max: 8,
      application_name: "ota-control-plane-integration-tests",
    });
    clientPool = new Pool({
      connectionString: process.env.TEST_CLIENT_DATABASE_URL,
      options: "-c search_path=ota,public",
      max: 8,
      application_name: "ota-control-plane-client-integration-tests",
    });
    attestationPool = new Pool({
      connectionString: process.env.TEST_ATTESTATION_DATABASE_URL,
      options: "-c search_path=ota,public",
      max: 4,
      application_name: "ota-control-plane-attestation-integration-tests",
    });
    fixturePool = new Pool({
      connectionString: process.env.TEST_MIGRATOR_DATABASE_URL,
      options: "-c search_path=ota,public",
      max: 2,
      application_name: "ota-control-plane-test-fixtures",
    });
    tokenAdminPool = new Pool({
      connectionString: process.env.TEST_TOKEN_ADMIN_DATABASE_URL,
      options: "-c search_path=ota,public",
      max: 2,
      application_name: "ota-control-plane-token-admin-tests",
    });
    const role = await pool.query<{ role_name: string; rolsuper: boolean; rolbypassrls: boolean }>(
      `SELECT current_user AS role_name, pg_roles.rolsuper, pg_roles.rolbypassrls
       FROM pg_roles WHERE pg_roles.rolname = current_user`,
    );
    if (role.rows[0]?.role_name !== "ota_admin" || role.rows[0]?.rolsuper || role.rows[0]?.rolbypassrls) {
      throw new Error("TEST_DATABASE_URL must use the non-superuser, NOBYPASSRLS ota_admin role.");
    }
    const clientRole = await clientPool.query<{ role_name: string; rolsuper: boolean; rolbypassrls: boolean }>(
      `SELECT current_user AS role_name, pg_roles.rolsuper, pg_roles.rolbypassrls
       FROM pg_roles WHERE pg_roles.rolname = current_user`,
    );
    if (clientRole.rows[0]?.role_name !== "ota_client" || clientRole.rows[0]?.rolsuper || clientRole.rows[0]?.rolbypassrls) {
      throw new Error("TEST_CLIENT_DATABASE_URL must use the non-superuser, NOBYPASSRLS ota_client role.");
    }
    const attestationRole = await attestationPool.query<{ role_name: string; rolsuper: boolean; rolbypassrls: boolean }>(
      `SELECT current_user AS role_name, pg_roles.rolsuper, pg_roles.rolbypassrls
       FROM pg_roles WHERE pg_roles.rolname = current_user`,
    );
    if (attestationRole.rows[0]?.role_name !== "ota_attestation" || attestationRole.rows[0]?.rolsuper || attestationRole.rows[0]?.rolbypassrls) {
      throw new Error("TEST_ATTESTATION_DATABASE_URL must use the non-superuser, NOBYPASSRLS ota_attestation role.");
    }

    await applyMigrations(fixturePool, fileURLToPath(new URL("../migrations/", import.meta.url)));
    app = await buildServer({
      pool,
      clientPool,
      attestationPool,
      logger: false,
      clientAttestationVerifier: fakeAttestationVerifier,
      clientAttestationRegistrationVerifier: fakeAttestationRegistrationVerifier,
    });

    const organizationA = randomUUID();
    const organizationB = randomUUID();
    const projectA = randomUUID();
    const projectB = randomUUID();
    const projectOtherTenant = randomUUID();
    const tokenA = createAdminBearer(organizationA);
    const tokenB = createAdminBearer(organizationB);
    const projectToken = createAdminBearer(organizationA);

    let appA!: AppFixture;
    let appB!: AppFixture;
    let appC!: AppFixture;
    await withTenantTransaction(fixturePool, organizationA, async (client) => {
      await client.query("INSERT INTO organizations (id, name, slug) VALUES ($1, 'Tenant A', $2)", [organizationA, `tenant-a-${organizationA.slice(0, 8)}`]);
      await client.query("INSERT INTO projects (id, organization_id, name, slug) VALUES ($1, $2, 'Project A', $3)", [projectA, organizationA, `project-a-${projectA.slice(0, 8)}`]);
      await client.query("INSERT INTO projects (id, organization_id, name, slug) VALUES ($1, $2, 'Project B', $3)", [projectB, organizationA, `project-b-${projectB.slice(0, 8)}`]);
      appA = await seedApplication(client, organizationA, projectA, "ios", fingerprintA, organizationA.slice(0, 8));
      appB = await seedApplication(client, organizationA, projectB, "ios", fingerprintB, organizationB.slice(0, 8));
      appC = await seedApplication(client, organizationA, projectB, "android", `sha256:${"c".repeat(64)}`, `android-${organizationA.slice(0, 8)}`);
      const releaseA = await seedRelease(client, organizationA, appA, "a");
      const releaseB = await seedRelease(client, organizationA, appB, "b");
      const releaseC = await seedRelease(client, organizationA, appC, "c");
      const artifactB = await seedArtifact(client, organizationA, appB, "c");
      const artifactC = await seedArtifact(client, organizationA, appC, "e");
      await client.query(
        `INSERT INTO release_artifacts (id, organization_id, application_id, release_id, artifact_id, kind)
         VALUES ($1, $2, $3, $4, $5, 'bundle')`,
        [randomUUID(), organizationA, appB.id, releaseB.id, artifactB.id],
      );
      await client.query(
        `INSERT INTO release_artifacts (id, organization_id, application_id, release_id, artifact_id, kind)
         VALUES ($1, $2, $3, $4, $5, 'bundle')`,
        [randomUUID(), organizationA, appC.id, releaseC.id, artifactC.id],
      );
      await markReleaseReady(client, organizationA, appB.id, releaseB.id);
      await markReleaseReady(client, organizationA, appC.id, releaseC.id);
      const issuedAt = new Date(Date.now() - 30_000);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
      await client.query(
        `INSERT INTO deployments
          (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
           deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_paused, rollout_salt,
           distribution_profile, change_class, issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 'active', $9, 100, false, $10, 'internal', 'bug-fix', $11, $12)`,
        [
          randomUUID(), organizationA, appB.id, appB.platformId, appB.channelId, releaseB.id, appB.runtimeProfileId,
          `dep_${randomBytes(12).toString("base64url")}`, `rollout_${randomBytes(12).toString("base64url")}`,
          randomBytes(32), issuedAt, expiresAt,
        ],
      );
      await client.query(
        `INSERT INTO deployments
          (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
           deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_paused, rollout_salt,
           distribution_profile, change_class, issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 'active', $9, 100, false, $10, 'internal', 'native', $11, $12)`,
        [
          randomUUID(), organizationA, appC.id, appC.platformId, appC.channelId, releaseC.id, appC.runtimeProfileId,
          `dep_${randomBytes(12).toString("base64url")}`, `rollout_${randomBytes(12).toString("base64url")}`,
          randomBytes(32), issuedAt, expiresAt,
        ],
      );
      // Keep a valid release for app A so a cross-application artifact reference can be rejected.
      await client.query("SELECT id FROM releases WHERE organization_id = $1 AND id = $2", [organizationA, releaseA.id]);
    });

    await withTenantTransaction(fixturePool, organizationB, async (client) => {
      await client.query("INSERT INTO organizations (id, name, slug) VALUES ($1, 'Tenant B', $2)", [organizationB, `tenant-b-${organizationB.slice(0, 8)}`]);
      await client.query("INSERT INTO projects (id, organization_id, name, slug) VALUES ($1, $2, 'Other tenant project', $3)", [projectOtherTenant, organizationB, `other-${projectOtherTenant.slice(0, 8)}`]);
    });

    await withTenantTransaction(tokenAdminPool, organizationA, async (client) => {
      await seedToken(client, organizationA, tokenA, "tenant admin", ["ota.read", "ota.apps.manage", "ota.releases.publish", "ota.deployments.manage", "ota.deployments.rollback"]);
      await seedToken(client, organizationA, projectToken, "project token", ["ota.read", "ota.apps.manage", "ota.releases.publish", "ota.deployments.manage", "ota.deployments.rollback"], projectA);
    });
    await withTenantTransaction(tokenAdminPool, organizationB, async (client) => {
      await seedToken(client, organizationB, tokenB, "read-only token", ["ota.read"]);
    });

    fixtures = {
      organizationA,
      organizationB,
      projectA,
      projectB,
      projectOtherTenant,
      appA,
      appB,
      appC,
      tokenA,
      tokenB,
      projectToken,
    };
  });

  afterAll(async () => {
    await app?.close();
    await pool?.end();
    await clientPool?.end();
    await attestationPool?.end();
    await fixturePool?.end();
    await tokenAdminPool?.end();
  });

  it("enforces RLS and tenant filters on admin list queries", async () => {
    const direct = await withTenantTransaction(pool, fixtures.organizationB, (client) =>
      client.query("SELECT id FROM projects WHERE organization_id = $1", [fixtures.organizationA]),
    );
    expect(direct.rowCount).toBe(0);

    const response = await app.inject({
      method: "GET",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.tokenB}` },
    });
    expect(response.statusCode).toBe(200);
    const body = response.json<{ data: Array<{ id: string }>; nextCursor: string | null }>();
    expect(body.data.map((project) => project.id)).toEqual([fixtures.projectOtherTenant]);
  });

  it("reports ready only when both admin and client pools use restricted roles", async () => {
    const response = await app.inject({ method: "GET", url: "/readyz" });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ready" });
  });

  it("publishes route schemas through the generated OpenAPI document", async () => {
    const response = await app.inject({ method: "GET", url: "/openapi.json" });
    expect(response.statusCode).toBe(200);
    const document = response.json<{ paths: Record<string, unknown> }>();
    expect(document.paths).toHaveProperty("/api/v1/admin/projects");
    expect(document.paths).toHaveProperty("/api/v1/admin/applications");
    expect(document.paths).toHaveProperty("/api/v1/client/update-check");
  });

  it("does not grant the runtime role permission to mint admin tokens", async () => {
    let errorCode: string | undefined;
    await withTenantTransaction(pool, fixtures.organizationA, async (client) => {
      await client.query("SAVEPOINT token_insert_permission");
      try {
        await client.query(
          `INSERT INTO api_tokens (id, organization_id, token_hash, name, scopes)
           VALUES ($1, $2, $3, 'forged token', ARRAY['ota.apps.manage'])`,
          [randomUUID(), fixtures.organizationA, randomBytes(32)],
        );
      } catch (error) {
        errorCode = (error as { code?: string }).code;
        await client.query("ROLLBACK TO SAVEPOINT token_insert_permission");
      }
    });
    expect(errorCode).toBe("42501");
  });

  it("keeps the public client role away from release/deployment publishing and admin tokens", async () => {
    const attempts = [
      clientPool.query("SELECT token_hash FROM api_tokens LIMIT 1"),
      clientPool.query(
        `INSERT INTO releases
          (id, organization_id, application_id, app_platform_id, runtime_profile_id, release_id, status, source_commit, build_id)
         VALUES ($1, $2, $3, $4, $5, $6, 'draft', 'commit', 'build')`,
        [randomUUID(), fixtures.organizationA, fixtures.appA.id, fixtures.appA.platformId, fixtures.appA.runtimeProfileId, `rel_${randomBytes(12).toString("base64url")}`],
      ),
      clientPool.query(
        `INSERT INTO deployments
          (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
           deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_salt, distribution_profile, change_class, issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'dep_abcdefgh', 1, 'active', 'rollout_abcdefgh', 100, $8, 'internal', 'bug-fix', now(), now() + interval '1 hour')`,
        [randomUUID(), fixtures.organizationA, fixtures.appA.id, fixtures.appA.platformId, fixtures.appA.channelId, randomUUID(), fixtures.appA.runtimeProfileId, randomBytes(32)],
      ),
    ];
    const results = await Promise.all(attempts.map(async (attempt) => {
      try {
        await attempt;
        return "unexpected-success";
      } catch (error) {
        return (error as { code?: string }).code;
      }
    }));
    expect(results).toEqual(["42501", "42501", "42501"]);

    const clientPrivileges = await clientPool.query<{ can_insert_keys: boolean; can_insert_key_index: boolean; can_insert_audit: boolean }>(
      `SELECT
         has_table_privilege(current_user, 'ota.client_attestation_keys', 'INSERT') AS can_insert_keys,
         has_table_privilege(current_user, 'ota.client_attestation_key_index', 'INSERT') AS can_insert_key_index,
         has_table_privilege(current_user, 'ota.audit_events', 'INSERT') AS can_insert_audit`,
    );
    expect(clientPrivileges.rows[0]).toEqual({ can_insert_keys: false, can_insert_key_index: false, can_insert_audit: false });
  });

  it("limits ota_attestation to key verification and enrollment state", async () => {
    const privileges = await attestationPool.query<{
      can_select_platforms: boolean;
      can_insert_keys: boolean;
      can_select_keys: boolean;
      can_insert_key_index: boolean;
      can_insert_audit: boolean;
      can_insert_tokens: boolean;
      can_create_objects: boolean;
    }>(
      `SELECT
         has_table_privilege(current_user, 'ota.app_platforms', 'SELECT') AS can_select_platforms,
         has_table_privilege(current_user, 'ota.client_attestation_keys', 'INSERT') AS can_insert_keys,
         has_table_privilege(current_user, 'ota.client_attestation_keys', 'SELECT') AS can_select_keys,
         has_table_privilege(current_user, 'ota.client_attestation_key_index', 'INSERT') AS can_insert_key_index,
         has_table_privilege(current_user, 'ota.audit_events', 'INSERT') AS can_insert_audit,
         has_table_privilege(current_user, 'ota.api_tokens', 'INSERT') AS can_insert_tokens,
         has_schema_privilege(current_user, 'ota', 'CREATE') AS can_create_objects`,
    );
    expect(privileges.rows[0]).toEqual({
      can_select_platforms: true,
      can_insert_keys: true,
      can_select_keys: true,
      can_insert_key_index: true,
      can_insert_audit: true,
      can_insert_tokens: false,
      can_create_objects: false,
    });
  });

  it("limits ota_token_admin to token and bootstrap-audit insertion", async () => {
    const privileges = await tokenAdminPool.query<{
      can_select_tokens: boolean;
      can_insert_tokens: boolean;
      can_update_tokens: boolean;
      can_delete_tokens: boolean;
      can_create_objects: boolean;
    }>(
      `SELECT
         has_table_privilege(current_user, 'ota.api_tokens', 'SELECT') AS can_select_tokens,
         has_table_privilege(current_user, 'ota.api_tokens', 'INSERT') AS can_insert_tokens,
         has_table_privilege(current_user, 'ota.api_tokens', 'UPDATE') AS can_update_tokens,
         has_table_privilege(current_user, 'ota.api_tokens', 'DELETE') AS can_delete_tokens,
         has_schema_privilege(current_user, 'ota', 'CREATE') AS can_create_objects`,
    );
    expect(privileges.rows[0]).toEqual({
      can_select_tokens: false,
      can_insert_tokens: true,
      can_update_tokens: false,
      can_delete_tokens: false,
      can_create_objects: false,
    });
  });

  it("restricts project-scoped tokens on every admin route", async () => {
    const projects = await app.inject({
      method: "GET",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.projectToken}` },
    });
    expect(projects.statusCode).toBe(200);
    expect(projects.json<{ data: Array<{ id: string }> }>().data.map((row) => row.id)).toEqual([fixtures.projectA]);

    const applications = await app.inject({
      method: "GET",
      url: "/api/v1/admin/applications",
      headers: { authorization: `Bearer ${fixtures.projectToken}` },
    });
    expect(applications.statusCode).toBe(200);
    expect(applications.json<{ data: Array<{ projectId: string }> }>().data.every((row) => row.projectId === fixtures.projectA)).toBe(true);

    const createOutsideProject = await app.inject({
      method: "POST",
      url: "/api/v1/admin/applications",
      headers: { authorization: `Bearer ${fixtures.projectToken}` },
      payload: {
        projectId: fixtures.projectB,
        name: "Forbidden",
        slug: "forbidden",
        platforms: [{
          platform: "ios",
          applicationIdentifier: "com.example.forbidden.ios",
          attestationConfig: { teamId: "TEAM123456", appAttestEnvironment: "development" },
        }],
      },
    });
    expect(createOutsideProject.statusCode).toBe(404);

    const registerRuntimeOutsideProject = await app.inject({
      method: "POST",
      url: `/api/v1/admin/applications/${fixtures.appB.id}/runtimes`,
      headers: { authorization: `Bearer ${fixtures.projectToken}` },
      payload: { descriptor: { schemaVersion: 1, applicationId: fixtures.appB.id, runtime: {}, keyId: "test", signature: {} } },
    });
    expect(registerRuntimeOutsideProject.statusCode).toBe(404);

    const createProject = await app.inject({
      method: "POST",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.projectToken}` },
      payload: { name: "Forbidden project", slug: "forbidden-project" },
    });
    expect(createProject.statusCode).toBe(403);
  });

  it("rejects missing scopes and treats public application IDs as non-admin credentials", async () => {
    const missingScope = await app.inject({
      method: "POST",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.tokenB}` },
      payload: { name: "No permission", slug: "no-permission" },
    });
    expect(missingScope.statusCode).toBe(403);

    const publicIdAsAdminToken = await app.inject({
      method: "GET",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.appA.publicId}` },
    });
    expect(publicIdAsAdminToken.statusCode).toBe(401);

    const noAdminToken = await app.inject({ method: "GET", url: "/api/v1/admin/projects" });
    expect(noAdminToken.statusCode).toBe(401);

    const publicUpdateCheck = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appA),
    });
    expect(publicUpdateCheck.statusCode).toBe(200);
    expect(publicUpdateCheck.json()).toEqual({ status: "no-update" });
  });

  it("rejects application/platform/runtime mismatches before serving an update", async () => {
    const runtimeMismatch = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appA, { runtimeFingerprint: `sha256:${"f".repeat(64)}` }),
    });
    expect(runtimeMismatch.statusCode).toBe(409);
    expect(runtimeMismatch.json<{ error: { code: string } }>().error.code).toBe("RUNTIME_MISMATCH");

    const platformMismatch = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appA, { platform: "android" }, fixtures.appC),
    });
    expect(platformMismatch.statusCode).toBe(409);
    expect(platformMismatch.json<{ error: { code: string } }>().error.code).toBe("PLATFORM_UNSUPPORTED");
  });

  it("registers Apple App Attest keys only after provider verification and persists key material", async () => {
    const installationId = `installation-${randomUUID()}`;
    const invalid = await issueAppAttestRegistration(fixtures.appA, installationId, "invalid-attestation");
    expect(invalid.response.statusCode).toBe(401);
    const wrongKey = await issueAppAttestRegistration(fixtures.appA, installationId, "key-id-mismatch");
    expect(wrongKey.response.statusCode).toBe(401);
    const wrongIdentity = await issueAppAttestRegistration(fixtures.appA, installationId, "identity-mismatch");
    expect(wrongIdentity.response.statusCode).toBe(401);

    const registered = await registerAppAttestKey(fixtures.appA, installationId);
    const persisted = await withTenantTransaction(fixturePool, fixtures.organizationA, async (client) =>
      client.query<{
        key_id: string;
        public_key_sha256: string;
        receipt_size: number;
        risk_assessment: string;
        assertion_counter: string;
      }>(
        `SELECT key_id, public_key_sha256, octet_length(receipt) AS receipt_size,
                risk_metadata->>'assessment' AS risk_assessment, assertion_counter::text
         FROM client_attestation_keys
         WHERE organization_id = $1 AND application_id = $2 AND installation_id = $3`,
        [fixtures.organizationA, fixtures.appA.id, installationId],
      ),
    );
    expect(persisted.rows).toHaveLength(1);
    expect(persisted.rows[0]).toMatchObject({
      key_id: registered.keyId,
      public_key_sha256: registered.publicKeySha256,
      risk_assessment: "low",
      assertion_counter: "0",
    });
    expect(persisted.rows[0]!.receipt_size).toBeGreaterThan(0);

    const audit = await withTenantTransaction(fixturePool, fixtures.organizationA, (client) =>
      client.query<{ actor_type: string; actor_token_id: string | null }>(
        `SELECT actor_type, actor_token_id FROM audit_events
         WHERE organization_id = $1 AND resource_type = 'client_attestation_key' AND resource_id = (
           SELECT id::text FROM client_attestation_keys
           WHERE organization_id = $1 AND application_id = $2 AND installation_id = $3
         )`,
        [fixtures.organizationA, fixtures.appA.id, installationId],
      ),
    );
    expect(audit.rows).toEqual([{ actor_type: "system", actor_token_id: null }]);

    const duplicateInstallation = await issueAppAttestRegistration(fixtures.appA, installationId);
    expect(duplicateInstallation.response.statusCode).toBe(409);
  });

  it("rejects attestation replay and a valid assertion from another application", async () => {
    const replayableBody = await attestedUpdateCheckBody(fixtures.appA);
    const first = await app.inject({ method: "POST", url: "/api/v1/client/update-check", payload: replayableBody });
    expect(first.statusCode).toBe(200);
    const replay = await app.inject({ method: "POST", url: "/api/v1/client/update-check", payload: replayableBody });
    expect(replay.statusCode).toBe(409);
    expect(replay.json<{ error: { code: string } }>().error.code).toBe("CLIENT_ATTESTATION_REPLAY");

    const spoofedIdentity = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appA, {}, fixtures.appB),
    });
    expect(spoofedIdentity.statusCode).toBe(401);
    expect(spoofedIdentity.json<{ error: { code: string } }>().error.code).toBe("CLIENT_ATTESTATION_NOT_REGISTERED");
  });

  it("fails closed when native attestation verification is not configured", async () => {
    const noVerifierApp = await buildServer({ pool, clientPool, attestationPool, logger: false });
    const challenge = await noVerifierApp.inject({
      method: "POST",
      url: "/api/v1/client/attestation-challenge",
      payload: {},
    });
    expect(challenge.statusCode).toBe(503);
    const update = await noVerifierApp.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: updateCheckBody(fixtures.appA),
    });
    expect(update.statusCode).toBe(503);
    expect(update.json<{ error: { code: string } }>().error.code).toBe("CLIENT_ATTESTATION_UNAVAILABLE");

    const previousNodeEnv = process.env.NODE_ENV;
    const previousLocalBypass = process.env.OTA_ALLOW_UNATTESTED_LOCAL;
    try {
      process.env.NODE_ENV = "development";
      process.env.OTA_ALLOW_UNATTESTED_LOCAL = "true";
      const localBody = updateCheckBody(fixtures.appA, { environment: "development", channel: "development" });
      const local = await noVerifierApp.inject({
        method: "POST",
        url: "/api/v1/client/update-check",
        remoteAddress: "127.0.0.1",
        payload: localBody,
      });
      expect(local.statusCode).toBe(200);
      expect(local.json()).toEqual({ status: "no-update" });

      const remote = await noVerifierApp.inject({
        method: "POST",
        url: "/api/v1/client/update-check",
        remoteAddress: "203.0.113.10",
        payload: localBody,
      });
      expect(remote.statusCode).toBe(503);

      process.env.NODE_ENV = "production";
      const production = await noVerifierApp.inject({
        method: "POST",
        url: "/api/v1/client/update-check",
        remoteAddress: "127.0.0.1",
        payload: localBody,
      });
      expect(production.statusCode).toBe(503);
    } finally {
      if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previousNodeEnv;
      if (previousLocalBypass === undefined) delete process.env.OTA_ALLOW_UNATTESTED_LOCAL;
      else process.env.OTA_ALLOW_UNATTESTED_LOCAL = previousLocalBypass;
    }
    await noVerifierApp.close();
  });

  it("serves an attestationMode optional platform without a provider proof, and only that platform", async () => {
    const suffix = `optional-${randomUUID().slice(0, 8)}`;
    let optionalApp!: AppFixture;
    await withTenantTransaction(fixturePool, fixtures.organizationA, async (client) => {
      optionalApp = await seedApplication(client, fixtures.organizationA, fixtures.projectA, "android", `sha256:${"9".repeat(64)}`, suffix, "optional");
    });
    const noVerifierApp = await buildServer({ pool, clientPool, attestationPool, logger: false });
    const previousNodeEnv = process.env.NODE_ENV;
    try {
      // Production, a remote caller and no attestation verifier at all: only the configured mode can explain a 200.
      process.env.NODE_ENV = "production";
      const installationId = `installation-${randomUUID()}`;
      const unattested = await noVerifierApp.inject({
        method: "POST", url: "/api/v1/client/update-check", remoteAddress: "203.0.113.10",
        payload: updateCheckBody(optionalApp, { installationId }),
      });
      expect(unattested.statusCode).toBe(200);
      expect(unattested.json()).toEqual({ status: "no-update" });

      const required = await noVerifierApp.inject({
        method: "POST", url: "/api/v1/client/update-check", remoteAddress: "203.0.113.10",
        payload: updateCheckBody(fixtures.appC),
      });
      expect(required.statusCode).toBe(503);
      expect(required.json<{ error: { code: string } }>().error.code).toBe("CLIENT_ATTESTATION_UNAVAILABLE");

      const event = (application: AppFixture, installation: string) => ({
        schemaVersion: 1, applicationPublicId: application.publicId, platform: application.platform, installationId: installation,
        events: [{ eventId: randomUUID(), installationId: installation, runtimeFingerprint: application.fingerprint, type: "update_check", occurredAt: new Date().toISOString() }],
      });
      const events = await noVerifierApp.inject({ method: "POST", url: "/api/v1/client/events", remoteAddress: "203.0.113.10", payload: event(optionalApp, installationId) });
      expect(events.statusCode).toBe(200);
      expect(events.json()).toEqual({ schemaVersion: 1, accepted: 1, duplicates: 0 });

      const requiredEvents = await noVerifierApp.inject({ method: "POST", url: "/api/v1/client/events", remoteAddress: "203.0.113.10", payload: event(fixtures.appC, installationId) });
      expect(requiredEvents.statusCode).toBe(401);
      expect(requiredEvents.json<{ error: { code: string } }>().error.code).toBe("CLIENT_ATTESTATION_REQUIRED");

      // A proof that is sent is still verified, even when the platform does not require one.
      const forged = await noVerifierApp.inject({
        method: "POST", url: "/api/v1/client/update-check", remoteAddress: "203.0.113.10",
        payload: updateCheckBody(optionalApp, {
          attestation: { schemaVersion: 1, provider: "google-play-integrity", challengeId: randomUUID(), nonce: "A".repeat(43), token: "forged" },
        }),
      });
      expect(forged.statusCode).toBe(503);
    } finally {
      if (previousNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previousNodeEnv;
      await noVerifierApp.close();
    }
  });

  it("accepts attestationMode only from the known values when creating an application", async () => {
    const create = (attestationMode: string) => app.inject({
      method: "POST", url: "/api/v1/admin/applications",
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: {
        projectId: fixtures.projectA, name: "Sideloaded", slug: `sideloaded-${randomUUID().slice(0, 8)}`,
        platforms: [{ platform: "android", applicationIdentifier: `com.example.sideloaded${randomUUID().slice(0, 8)}`,
          attestationConfig: { signingCertificateSha256: "e".repeat(64), attestationMode } }],
      },
    });
    expect((await create("optional")).statusCode).toBe(201);
    expect((await create("disabled")).statusCode).toBe(400);
  });

  it("keeps runtime registration closed without a trusted descriptor verifier", async () => {
    const response = await app.inject({
      method: "POST",
      url: `/api/v1/admin/applications/${fixtures.appA.id}/runtimes`,
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: {
        descriptor: {
          schemaVersion: 1,
          applicationId: fixtures.appA.id,
          runtime: {},
          keyId: "test",
          signature: {},
        },
      },
    });
    expect(response.statusCode).toBe(503);
    expect(response.json<{ error: { code: string } }>().error.code).toBe("RUNTIME_DESCRIPTOR_VERIFICATION_UNAVAILABLE");
  });

  it("blocks native changes and requires versioned approval for public store profiles", async () => {
    const nativeResponse = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appC),
    });
    expect(nativeResponse.statusCode).toBe(409);
    expect(nativeResponse.json<{ error: { code: string } }>().error.code).toBe("POLICY_REJECTED");

    await withTenantTransaction(pool, fixtures.organizationA, async (client) => {
      await client.query(
        "UPDATE deployments SET status = 'superseded' WHERE organization_id = $1 AND application_id = $2 AND status = 'active'",
        [fixtures.organizationA, fixtures.appC.id],
      );
      const issuedAt = new Date(Date.now() - 30_000);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
      await client.query(
        `INSERT INTO deployments
          (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
           deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_paused, rollout_salt,
           distribution_profile, change_class, issued_at, expires_at)
         SELECT $1, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
           $2, 2, 'active', $3, 100, false, $4, 'app-store-public', 'feature', $5, $6
         FROM deployments WHERE organization_id = $7 AND application_id = $8 AND sequence = 1`,
        [
          randomUUID(), `dep_${randomBytes(12).toString("base64url")}`, `rollout_${randomBytes(12).toString("base64url")}`,
          randomBytes(32), issuedAt, expiresAt, fixtures.organizationA, fixtures.appC.id,
        ],
      );
    });

    const missingPolicy = await app.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appC),
    });
    expect(missingPolicy.statusCode).toBe(503);
    expect(missingPolicy.json<{ error: { code: string } }>().error.code).toBe("DISTRIBUTION_POLICY_UNAVAILABLE");

    const policyApp = await buildServer({
      pool,
      clientPool,
      attestationPool,
      logger: false,
      clientAttestationVerifier: fakeAttestationVerifier,
      distributionPolicyEvaluator: {
        evaluate: async (input) => {
          expect(input.distributionProfile).toBe("app-store-public");
          expect(input.changeClass).toBe("feature");
          expect(input.applicationIdentifier).toBe(fixtures.appC.applicationIdentifier);
          return { approved: true, approvalId: "approval-2026-001", policyVersion: "policy-2026.12" };
        },
      },
      signer: {
        getActiveKeyId: async () => "test-release-key",
        sign: async () => ({ algorithm: "Ed25519" as const, keyId: "test-release-key", signature: "A".repeat(86) }),
      },
      artifactStorage: {
        createDownloadUrl: async (artifact) => ({
          url: `http://127.0.0.1:9000/${artifact.storageKey}`,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
      },
    });
    const approved = await policyApp.inject({
      method: "POST",
      url: "/api/v1/client/update-check",
      payload: await attestedUpdateCheckBody(fixtures.appC),
    });
    expect(approved.statusCode).toBe(200);
    expect(approved.json<{ deployment: { policy: { distributionProfile: string; changeClass: string; approvalId: string; policyVersion: string } } }>().deployment.policy).toEqual({
      distributionProfile: "app-store-public",
      changeClass: "feature",
      approvalId: "approval-2026-001",
      policyVersion: "policy-2026.12",
    });
    await policyApp.close();
  });

  it("rejects cross-application foreign keys inside one tenant", async () => {
    let errorCode: string | undefined;
    await withTenantTransaction(pool, fixtures.organizationA, async (client) => {
      const releaseA = await client.query<{ id: string }>(
        "SELECT id FROM releases WHERE organization_id = $1 AND application_id = $2",
        [fixtures.organizationA, fixtures.appA.id],
      );
      const artifactB = await client.query<{ id: string }>(
        "SELECT id FROM artifacts WHERE organization_id = $1 AND application_id = $2",
        [fixtures.organizationA, fixtures.appB.id],
      );
      await client.query("SAVEPOINT cross_application_reference");
      try {
        await client.query(
          `INSERT INTO release_artifacts (id, organization_id, application_id, release_id, artifact_id, kind)
           VALUES ($1, $2, $3, $4, $5, 'bundle')`,
          [randomUUID(), fixtures.organizationA, fixtures.appA.id, releaseA.rows[0]!.id, artifactB.rows[0]!.id],
        );
      } catch (error) {
        errorCode = (error as { code?: string }).code;
        await client.query("ROLLBACK TO SAVEPOINT cross_application_reference");
      }
    });
    expect(errorCode).toBe("23503");

    let runtimeReferenceError: string | undefined;
    await withTenantTransaction(pool, fixtures.organizationA, async (client) => {
      await client.query("SAVEPOINT cross_application_runtime");
      try {
        await client.query(
          `INSERT INTO releases
            (id, organization_id, application_id, app_platform_id, runtime_profile_id, release_id, status, source_commit, build_id)
           VALUES ($1, $2, $3, $4, $5, $6, 'draft', 'commit', 'build')`,
          [randomUUID(), fixtures.organizationA, fixtures.appA.id, fixtures.appB.platformId, fixtures.appB.runtimeProfileId, `rel_${randomBytes(12).toString("base64url")}`],
        );
      } catch (error) {
        runtimeReferenceError = (error as { code?: string }).code;
        await client.query("ROLLBACK TO SAVEPOINT cross_application_runtime");
      }
    });
    expect(runtimeReferenceError).toBe("23503");
  });

  it("prevents ota_admin from inserting already-published or incomplete releases and deployments", async () => {
    const codes: string[] = [];
    await withTenantTransaction(pool, fixtures.organizationA, async (client) => {
      const readyRelease = await client.query<{ id: string }>(
        "SELECT id FROM releases WHERE organization_id = $1 AND application_id = $2 AND status = 'ready'",
        [fixtures.organizationA, fixtures.appB.id],
      );
      const draftRelease = await client.query<{ id: string }>(
        "SELECT id FROM releases WHERE organization_id = $1 AND application_id = $2 AND status = 'draft'",
        [fixtures.organizationA, fixtures.appA.id],
      );
      const artifact = await client.query<{ id: string }>(
        "SELECT id FROM artifacts WHERE organization_id = $1 AND application_id = $2",
        [fixtures.organizationA, fixtures.appB.id],
      );

      const attempts = [
        {
          name: "release_insert_ready_guard",
          sql: `INSERT INTO releases
            (id, organization_id, application_id, app_platform_id, runtime_profile_id, release_id, status, source_commit, build_id)
           VALUES ($1, $2, $3, $4, $5, $6, 'ready', 'commit', 'build')`,
          values: [randomUUID(), fixtures.organizationA, fixtures.appA.id, fixtures.appA.platformId, fixtures.appA.runtimeProfileId, `rel_${randomBytes(12).toString("base64url")}`],
        },
        {
          name: "release_artifact_after_ready_guard",
          sql: `INSERT INTO release_artifacts (id, organization_id, application_id, release_id, artifact_id, kind)
           VALUES ($1, $2, $3, $4, $5, 'bundle')`,
          values: [randomUUID(), fixtures.organizationA, fixtures.appB.id, readyRelease.rows[0]!.id, artifact.rows[0]!.id],
        },
        {
          name: "deployment_insert_paused_guard",
          sql: `INSERT INTO deployments
            (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
             deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_salt, distribution_profile,
             change_class, issued_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 2, 'paused', $9, 100, $10, 'internal', 'bug-fix', now(), now() + interval '1 hour')`,
          values: [randomUUID(), fixtures.organizationA, fixtures.appB.id, fixtures.appB.platformId, fixtures.appB.channelId, readyRelease.rows[0]!.id, fixtures.appB.runtimeProfileId, `dep_${randomBytes(12).toString("base64url")}`, `rollout_${randomBytes(12).toString("base64url")}`, randomBytes(32)],
        },
        {
          name: "deployment_insert_unready_release_guard",
          sql: `INSERT INTO deployments
            (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
             deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_salt, distribution_profile,
             change_class, issued_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 'active', $9, 100, $10, 'internal', 'bug-fix', now(), now() + interval '1 hour')`,
          values: [randomUUID(), fixtures.organizationA, fixtures.appA.id, fixtures.appA.platformId, fixtures.appA.channelId, draftRelease.rows[0]!.id, fixtures.appA.runtimeProfileId, `dep_${randomBytes(12).toString("base64url")}`, `rollout_${randomBytes(12).toString("base64url")}`, randomBytes(32)],
        },
      ];
      for (const attempt of attempts) {
        await client.query(`SAVEPOINT ${attempt.name}`);
        try {
          await client.query(attempt.sql, attempt.values);
          codes.push("unexpected-success");
        } catch (error) {
          codes.push((error as { code?: string }).code ?? "unknown");
          await client.query(`ROLLBACK TO SAVEPOINT ${attempt.name}`);
        }
      }
    });
    expect(codes).toEqual(["23514", "23514", "23514", "23514"]);
  });

  it("enforces immutable runtime/artifact data and constrained release/deployment transitions", async () => {
    const codes: string[] = [];
    await withTenantTransaction(fixturePool, fixtures.organizationA, async (client) => {
      const runtime = await client.query<{ id: string }>(
        "SELECT id FROM runtime_profiles WHERE organization_id = $1 AND application_id = $2",
        [fixtures.organizationA, fixtures.appA.id],
      );
      const release = await client.query<{ id: string }>(
        "SELECT id FROM releases WHERE organization_id = $1 AND application_id = $2 AND status = 'ready'",
        [fixtures.organizationA, fixtures.appB.id],
      );
      const deployment = await client.query<{ id: string }>(
        "SELECT id FROM deployments WHERE organization_id = $1 AND application_id = $2 AND status = 'active'",
        [fixtures.organizationA, fixtures.appB.id],
      );

      const attempts = [
        {
          name: "runtime_profile_immutable",
          sql: "UPDATE runtime_profiles SET framework_id = $1 WHERE organization_id = $2 AND id = $3",
          values: [`sha256:${"f".repeat(64)}`, fixtures.organizationA, runtime.rows[0]!.id],
        },
        {
          name: "release_transition",
          sql: "UPDATE releases SET status = 'uploaded' WHERE organization_id = $1 AND id = $2",
          values: [fixtures.organizationA, release.rows[0]!.id],
        },
        {
          name: "deployment_payload_immutable",
          sql: "UPDATE deployments SET rollout_percentage = 50 WHERE organization_id = $1 AND id = $2",
          values: [fixtures.organizationA, deployment.rows[0]!.id],
        },
        {
          name: "deployment_pause_transition",
          sql: "UPDATE deployments SET status = 'paused' WHERE organization_id = $1 AND id = $2",
          values: [fixtures.organizationA, deployment.rows[0]!.id],
        },
      ];
      for (const attempt of attempts) {
        await client.query(`SAVEPOINT ${attempt.name}`);
        try {
          await client.query(attempt.sql, attempt.values);
          codes.push("unexpected-success");
        } catch (error) {
          codes.push((error as { code?: string }).code ?? "unknown");
          await client.query(`ROLLBACK TO SAVEPOINT ${attempt.name}`);
        }
      }
    });
    expect(codes).toEqual(["55000", "55000", "55000", "55000"]);
  });

  it("creates projects and applications without accepting tenant IDs from request bodies", async () => {
    const forgedTenant = await app.inject({
      method: "POST",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: { name: "Forged", slug: "forged", organizationId: fixtures.organizationB },
    });
    expect(forgedTenant.statusCode).toBe(400);

    const project = await app.inject({
      method: "POST",
      url: "/api/v1/admin/projects",
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: { name: "Created project", slug: `created-${randomUUID().slice(0, 8)}` },
    });
    expect(project.statusCode).toBe(201);

    const forgedApplication = await app.inject({
      method: "POST",
      url: "/api/v1/admin/applications",
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: {
        projectId: fixtures.projectA,
        name: "Forged app",
        slug: "forged-app",
        platforms: [{
          platform: "ios",
          applicationIdentifier: "com.example.forged.ios",
          attestationConfig: { teamId: "TEAM123456", appAttestEnvironment: "development" },
        }],
        organizationId: fixtures.organizationB,
      },
    });
    expect(forgedApplication.statusCode).toBe(400);

    const createdSuffix = randomUUID().replaceAll("-", "").slice(0, 12);
    const createdApplication = await app.inject({
      method: "POST",
      url: "/api/v1/admin/applications",
      headers: { authorization: `Bearer ${fixtures.tokenA}` },
      payload: {
        projectId: fixtures.projectA,
        name: "Created app",
        slug: `created-${randomUUID().slice(0, 8)}`,
        platforms: [
          { platform: "ios", applicationIdentifier: `com.example.created.${createdSuffix}.ios`, attestationConfig: { teamId: "TEAM123456", appAttestEnvironment: "development" } },
          { platform: "android", applicationIdentifier: `com.example.created.${createdSuffix}.android`, attestationConfig: { signingCertificateSha256: "e".repeat(64) } },
        ],
      },
    });
    expect(createdApplication.statusCode).toBe(201);
    expect(createdApplication.json<{ platforms: string[] }>().platforms).toEqual(["ios", "android"]);
  });

  it("fails closed without signing/storage and permits only loopback HTTP in development", async () => {
    const body = await attestedUpdateCheckBody(fixtures.appB);
    const unavailable = await app.inject({ method: "POST", url: "/api/v1/client/update-check", payload: body });
    expect(unavailable.statusCode).toBe(503);
    expect(unavailable.json<{ error: { code: string } }>().error.code).toBe("SERVICE_UNAVAILABLE");

    const signer = {
      getActiveKeyId: async () => "test-release-key",
      sign: async () => ({ algorithm: "Ed25519" as const, keyId: "test-release-key", signature: "A".repeat(86) }),
    };
    const originalNodeEnv = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "test";
      const localStorageApp = await buildServer({
        pool,
        clientPool,
        attestationPool,
        logger: false,
        clientAttestationVerifier: fakeAttestationVerifier,
        signer,
        artifactStorage: {
          createDownloadUrl: async (artifact) => ({
            url: `http://127.0.0.1:9000/${artifact.storageKey}`,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
        },
      });
      const localResponse = await localStorageApp.inject({ method: "POST", url: "/api/v1/client/update-check", payload: await attestedUpdateCheckBody(fixtures.appB) });
      expect(localResponse.statusCode).toBe(200);
      expect(localResponse.json<{ status: string }>().status).toBe("update");
      await localStorageApp.close();

      process.env.NODE_ENV = "production";
      const insecureStorageApp = await buildServer({
        pool,
        clientPool,
        attestationPool,
        logger: false,
        clientAttestationVerifier: fakeAttestationVerifier,
        signer,
        artifactStorage: {
          createDownloadUrl: async (artifact) => ({
            url: `http://storage.example.invalid/${artifact.storageKey}`,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
        },
      });
      const insecureResponse = await insecureStorageApp.inject({ method: "POST", url: "/api/v1/client/update-check", payload: await attestedUpdateCheckBody(fixtures.appB) });
      expect(insecureResponse.statusCode).toBe(503);
      await insecureStorageApp.close();
    } finally {
      if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = originalNodeEnv;
    }
  });

  it("runs signed release lifecycle with real filesystem bytes, project scopes, sequence locks and healthy rollback", async () => {
    const directory = await mkdtemp(join(tmpdir(), "ota-release-lifecycle-"));
    const store = new FileSystemArtifactStore({ rootDirectory: directory });
    const secondKey = generateKeyPairSync("ed25519");
    let activeKeyId = fixtureKeyId;
    let signatureCalls = 0;
    const lifecycle = await buildServer({pool,clientPool,attestationPool,logger:false,clientAttestationVerifier:fakeAttestationVerifier,clientAttestationRegistrationVerifier:fakeAttestationRegistrationVerifier,artifactStore:store,
      signer:{getActiveKeyId:async()=>activeKeyId,sign:async(payload,keyId)=>{signatureCalls++;return signPayload(payload,keyId,keyId===fixtureKeyId?fixtureSigningKey.privateKey:secondKey.privateKey);}},
      artifactStorage:{createDownloadUrl:async artifact=>({url:`http://127.0.0.1:9000/${artifact.storageKey}`,expiresAt:new Date(Date.now()+60_000).toISOString()})},
    });
    const base=`/api/v1/admin/applications/${fixtures.appA.id}`;
    const headers={authorization:`Bearer ${fixtures.projectToken}`};
    const draftBody={platform:"ios",runtimeFingerprint:fixtures.appA.fingerprint,sourceCommit:"commit-lifecycle",buildId:"build-lifecycle"};
    async function draft() {
      const result=await lifecycle.inject({method:"POST",url:`${base}/releases`,headers,payload:draftBody});
      expect(result.statusCode).toBe(201);
      return result.json<Release>();
    }
    async function upload(release:Release, bytes:Buffer, body=bytes) {
      const sha256=hashBytes(bytes).sha256;
      return lifecycle.inject({method:"PUT",url:`${base}/releases/${release.releaseId}/artifacts/${sha256}`,headers:{...headers,"content-type":"application/octet-stream","x-ota-artifact-size":String(bytes.length),"x-ota-artifact-kind":"bundle","x-ota-artifact-content-type":"application/vnd.hermes.bytecode"},payload:body});
    }
    async function validate(release:Release) {return lifecycle.inject({method:"POST",url:`${base}/releases/${release.releaseId}/validate`,headers,payload:{}});}
    const channel=`${base}/channels/${fixtures.appA.developmentChannelId}`;
    const publish=(release:Release)=>lifecycle.inject({method:"POST",url:`${channel}/publish`,headers,payload:{releaseId:release.releaseId,rolloutPercentage:100,distributionProfile:"internal",changeClass:"bug-fix"}});
    try {
      const forbidden=await lifecycle.inject({method:"POST",url:`/api/v1/admin/applications/${fixtures.appB.id}/releases`,headers,payload:draftBody});
      expect(forbidden.statusCode).toBe(404);
      const foreign=await lifecycle.inject({method:"GET",url:`${base}/releases`,headers:{authorization:`Bearer ${fixtures.tokenB}`}});
      expect(foreign.statusCode).toBe(404);
      const first=await draft();
      expect((await publish(first)).statusCode).toBe(409);
      const bytes=Buffer.from("first verified bundle");
      expect((await upload(first,bytes,Buffer.from("bad"))).statusCode).toBe(422);
      const uploaded=await upload(first,bytes);
      expect(uploaded.statusCode).toBe(201);
      expect(uploaded.json<Artifact>().sha256).toBe(hashBytes(bytes).sha256);
      expect((await upload(first,bytes)).statusCode).toBe(200);
      const validated=await validate(first);
      expect(validated.statusCode).toBe(200);
      const manifest=SignedReleaseManifestSchema.parse(validated.json());
      const {signature,...payload}=manifest;
      expect(verifyPayload(payload,signature,new Map([[fixtureKeyId,fixtureSigningKey.publicKey]]))).toBe(true);
      activeKeyId="rotated-key";
      expect((await validate(first)).json()).toEqual(manifest);
      expect(signatureCalls).toBe(1);
      expect((await upload(first,Buffer.from("different bundle"))).statusCode).toBe(409);
      const firstPublished=await publish(first);
      expect(firstPublished.statusCode).toBe(201);
      const firstDeployment=firstPublished.json<Deployment>();
      const checkInput=await attestedUpdateCheckBody(fixtures.appA,{environment:"development",channel:"development",installationId:"lifecycle-installation"});
      const check=await lifecycle.inject({method:"POST",url:"/api/v1/client/update-check",payload:checkInput});
      expect(check.statusCode).toBe(200);
      const checkBody=check.json();
      expect(checkBody.release).toEqual(manifest);
      expect(checkBody.deployment.keyId).toBe(activeKeyId);
      expect(verifyPayload((({signature: _signature,...envelope})=>envelope)(checkBody.deployment),checkBody.deployment.signature,new Map([[activeKeyId,secondKey.publicKey]]))).toBe(true);
      const second=await draft();
      expect((await upload(second,Buffer.from("second verified bundle"))).statusCode).toBe(201);
      expect((await validate(second)).statusCode).toBe(200);
      expect((await publish(second)).statusCode).toBe(201);
      const rollback=()=>lifecycle.inject({method:"POST",url:`${channel}/rollback`,headers,payload:{releaseId:first.releaseId}});
      expect((await rollback()).statusCode).toBe(409);
      const eventChallenge=(await lifecycle.inject({method:"POST",url:"/api/v1/client/attestation-challenge",payload:{}})).json<{challengeId:string;nonce:string}>();
      const batch=ClientEventsBatchRequestSchema.parse({
        schemaVersion:1,applicationPublicId:fixtures.appA.publicId,platform:"ios",installationId:"lifecycle-installation",
        events:[{eventId:randomUUID(),installationId:"lifecycle-installation",deploymentId:firstDeployment.deploymentId,releaseId:first.releaseId,runtimeFingerprint:fixtures.appA.fingerprint,type:"startup_confirmed",occurredAt:new Date().toISOString(),detail:"activated after cold start"}],
        attestation:{...checkInput.attestation,challengeId:eventChallenge.challengeId,nonce:eventChallenge.nonce,token:"placeholder"},
      });
      batch.attestation!.token=JSON.stringify({...JSON.parse(checkInput.attestation.token),nonce:eventChallenge.nonce,requestHash:computeClientEventsRequestHash(batch,eventChallenge.nonce),previousCounter:1,assertionCounter:2});
      const eventResult=await lifecycle.inject({method:"POST",url:"/api/v1/client/events",payload:batch});
      expect(eventResult.statusCode).toBe(200);
      expect(eventResult.json()).toEqual({schemaVersion:1,accepted:1,duplicates:0});
      const timeline=await lifecycle.inject({method:"GET",url:`${base}/installations/lifecycle-installation/events`,headers});
      expect(timeline.json<{data:{type:string;detail:string|null}[]}>().data).toMatchObject([{type:"startup_confirmed",detail:"activated after cold start"}]);
      const roll=await rollback();
      expect(roll.statusCode).toBe(201);
      expect(roll.json<Deployment>().releaseId).toBe(first.releaseId);
      const patch=(rolloutPercentage:number, token:string)=>lifecycle.inject({method:"PATCH",url:`${channel}/rollout`,headers:{authorization:`Bearer ${token}`},payload:{rolloutPercentage,rolloutPaused:false}});
      const simultaneous=await Promise.all([patch(25,fixtures.tokenA),patch(75,fixtures.projectToken)]);
      expect(simultaneous.map(r=>r.statusCode)).toEqual([201,201]);
      const seq=simultaneous.map(r=>r.json<Deployment>().sequence).sort((a,b)=>a-b);
      expect(seq).toEqual([roll.json<Deployment>().sequence+1,roll.json<Deployment>().sequence+2]);
      const metrics=await lifecycle.inject({method:"GET",url:`${channel}/metrics`,headers});
      expect(metrics.json()).toEqual({counts:{startup_confirmed:1}});
      const list=await lifecycle.inject({method:"GET",url:`${channel}/deployments`,headers});
      expect(list.json<{items:Deployment[]}>().items.filter(d=>d.status==="active")).toHaveLength(1);
    } finally { await lifecycle.close(); await rm(directory,{recursive:true,force:true}); }
  });

  it("derives per-installation deployment state, timelines and failure counts for admins", async () => {
    const org = fixtures.organizationA;
    const now = Date.now();
    const at = (seconds: number) => new Date(now - seconds * 1000);
    const ids = { confirmed: `inst-confirmed-${randomUUID()}`, failed: `inst-failed-${randomUUID()}`, idle: `inst-idle-${randomUUID()}`, outsider: `inst-outsider-${randomUUID()}` };
    const seeded = await withTenantTransaction(fixturePool, org, async (client) => {
      const application = await seedApplication(client, org, fixtures.projectA, "android", `sha256:${"9".repeat(64)}`, `installs-${randomUUID().slice(0, 8)}`);
      const release = await seedRelease(client, org, application, "installs");
      const artifact = await seedArtifact(client, org, application, "9");
      await client.query("INSERT INTO release_artifacts (id, organization_id, application_id, release_id, artifact_id, kind) VALUES ($1,$2,$3,$4,$5,'bundle')", [randomUUID(), org, application.id, release.id, artifact.id]);
      await markReleaseReady(client, org, application.id, release.id);
      const deployment = async (sequence: number) => {
        const id = randomUUID(), publicId = `dep_${randomBytes(12).toString("base64url")}`;
        await client.query(
          `INSERT INTO deployments (id, organization_id, application_id, app_platform_id, channel_id, release_id, runtime_profile_id,
             deployment_id, sequence, status, rollout_id, rollout_percentage, rollout_paused, rollout_salt, distribution_profile, change_class, issued_at, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10,100,false,$11,'internal','bug-fix',$12,$13)`,
          [id, org, application.id, application.platformId, application.channelId, release.id, application.runtimeProfileId, publicId, sequence,
            `rollout_${randomBytes(12).toString("base64url")}`, randomBytes(32), at(600), new Date(now + 3_600_000)]);
        return { id, publicId };
      };
      const old = await deployment(1);
      await client.query("UPDATE deployments SET status='superseded' WHERE organization_id=$1 AND id=$2", [org, old.id]);
      const current = await deployment(2);
      const install = async (installationId: string, lastSeenSecondsAgo: number) => client.query(
        "INSERT INTO installations (id, organization_id, application_id, app_platform_id, installation_id, platform, last_seen_at) VALUES ($1,$2,$3,$4,$5,'android',$6)",
        [randomUUID(), org, application.id, application.platformId, installationId, at(lastSeenSecondsAgo)]);
      const receipt = (installationId: string, deploymentId: string, secondsAgo: number) => client.query(
        "INSERT INTO delivery_receipts (organization_id, application_id, deployment_id, release_id, installation_id, runtime_fingerprint, delivered_at) VALUES ($1,$2,$3,$4,$5,$6,$7)",
        [org, application.id, deploymentId, release.id, installationId, application.fingerprint, at(secondsAgo)]);
      const event = (installationId: string, deploymentId: string | null, type: string, secondsAgo: number, errorCode: string | null = null, detail?: string) => client.query(
        `INSERT INTO update_events (id, organization_id, application_id, event_id, installation_id, deployment_id, release_id, runtime_fingerprint, event_type, occurred_at, error_code, metadata)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)`,
        [randomUUID(), org, application.id, `evt-${randomUUID()}`, installationId, deploymentId, deploymentId ? release.id : null, application.fingerprint, type, at(secondsAgo), errorCode,
          JSON.stringify(detail ? { detail } : {})]);
      await install(ids.confirmed, 10); await install(ids.failed, 20); await install(ids.idle, 30); await install(ids.outsider, 5);
      for (const id of [ids.confirmed, ids.failed, ids.idle]) await receipt(id, old.id, 500);
      await receipt(ids.confirmed, current.id, 100); await receipt(ids.failed, current.id, 100);
      // Batched events arrive out of order: confirmation is recorded before the download that preceded it.
      await event(ids.confirmed, current.id, "startup_confirmed", 50);
      await event(ids.confirmed, current.id, "download_started", 90);
      await event(ids.confirmed, current.id, "download_completed", 80);
      await event(ids.failed, current.id, "download_started", 90);
      await event(ids.failed, current.id, "startup_failed", 40, null, "TypeError: undefined is not a function (activate)");
      await event(ids.idle, old.id, "startup_confirmed", 400);
      await event(ids.outsider, null, "update_check", 5);
      return { application, current, old };
    });
    const base = `/api/v1/admin/applications/${seeded.application.id}`;
    const get = (url: string, token = fixtures.tokenA) => app.inject({ method: "GET", url: `${base}${url}`, headers: { authorization: `Bearer ${token}` } });

    const listed = await get(`/channels/${seeded.application.channelId}/installations`);
    expect(listed.statusCode).toBe(200);
    const body = listed.json<{ deploymentId: string; data: { installationId: string; state: string; releaseId: string | null; offeredAt: string | null; lastEvent: { type: string } | null }[]; nextCursor: string | null }>();
    expect(body.deploymentId).toBe(seeded.current.publicId);
    expect(body.data.map((row) => [row.installationId, row.state])).toEqual([[ids.confirmed, "confirmed"], [ids.failed, "failed"], [ids.idle, "not_offered"]]);
    expect(body.data[2]!.offeredAt).toBeNull();
    expect(body.data[2]!.lastEvent?.type).toBe("startup_confirmed");
    expect(body.nextCursor).toBeNull();

    const page = await get(`/channels/${seeded.application.channelId}/installations?limit=1`);
    const firstPage = page.json<{ data: { installationId: string }[]; nextCursor: string }>();
    expect(firstPage.data.map((row) => row.installationId)).toEqual([ids.confirmed]);
    const second = (await get(`/channels/${seeded.application.channelId}/installations?limit=1&cursor=${firstPage.nextCursor}`)).json<{ data: { installationId: string }[] }>();
    expect(second.data.map((row) => row.installationId)).toEqual([ids.failed]);
    expect((await get(`/channels/${seeded.application.channelId}/installations?cursor=bogus`)).statusCode).toBe(400);

    const filtered = (await get(`/channels/${seeded.application.channelId}/installations?state=not_offered`)).json<{ data: { installationId: string }[] }>();
    expect(filtered.data.map((row) => row.installationId)).toEqual([ids.idle]);
    const previous = (await get(`/channels/${seeded.application.channelId}/installations?deploymentId=${seeded.old.publicId}`)).json<{ data: { installationId: string; state: string }[] }>();
    expect(previous.data.find((row) => row.installationId === ids.idle)?.state).toBe("confirmed");
    expect(previous.data.find((row) => row.installationId === ids.failed)?.state).toBe("offered");

    const timeline = await get(`/installations/${ids.failed}/events`);
    expect(timeline.statusCode).toBe(200);
    expect(timeline.json<{ data: { type: string; errorCode: string | null; detail: string | null; deploymentId: string }[] }>().data).toMatchObject([
      { type: "startup_failed", errorCode: null, detail: "TypeError: undefined is not a function (activate)", deploymentId: seeded.current.publicId },
      { type: "download_started", errorCode: null, detail: null },
    ]);
    expect((await get(`/installations/inst-unknown-${randomUUID()}/events`)).statusCode).toBe(404);

    const errors = await get(`/channels/${seeded.application.channelId}/errors`);
    expect(errors.json()).toEqual({ deploymentId: seeded.current.publicId, counts: [{ type: "startup_failed", errorCode: null, installations: 1 }] });

    // Tenant isolation: another organization's token cannot see this application.
    expect((await get(`/installations/${ids.failed}/events`, fixtures.tokenB)).statusCode).toBe(404);
    expect((await app.inject({ method: "GET", url: `${base}/channels/${seeded.application.channelId}/errors`, headers: {} })).statusCode).toBe(401);
  });

});
