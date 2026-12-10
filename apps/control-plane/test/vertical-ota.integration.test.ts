import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import { Pool } from "pg";
import { GooglePlayIntegrityVerifier } from "@ota/attestation";
import {
  ClientEventsBatchRequestSchema, UpdateCheckRequestSchema, UpdateCheckResponseSchema,
  type Application, type Channel, type Deployment, type ClientEvent, type Release,
} from "@ota/protocol";
import { createRuntimeDescriptor } from "@ota/nitroui-adapter/runtime-descriptor";
import { hashBytes, signPayload, verifyPayload, type PublicKeySet } from "@ota/security";
import { FileSystemArtifactStore } from "@ota/storage";
import { LocalOtaClient } from "@ota/client-core/local";
import { createAdminBearer, hashAdminBearer } from "../src/auth.js";
import { applyMigrations } from "../src/migrations.js";
import { withTenantTransaction } from "../src/db.js";
import { buildServer } from "../src/server.js";
import { NativeAttestationProvider, PostgresAttestationIdentityResolver } from "../src/attestation-provider.js";
import { computeClientEventsRequestHash, computeUpdateCheckRequestHash, toPlayIntegrityRequestHash } from "../src/attestation.js";
import { Ed25519ReleaseSigner } from "../src/signing.js";
import { SignedNitroRuntimeVerifier } from "../src/runtime-verifier.js";
import { SignedArtifactDownloads } from "../src/artifact-downloads.js";
import { VerifiedArtifactStorage } from "../src/storage-adapter.js";

const integration = process.env.TEST_DATABASE_URL ? describe : describe.skip;
const scopes = ["ota.read", "ota.apps.manage", "ota.releases.publish", "ota.deployments.manage", "ota.deployments.rollback"];
const certificate = "ab".repeat(32);

async function freePort(): Promise<number> {
  const listener = createServer();
  await new Promise<void>((resolve, reject) => { listener.once("error", reject); listener.listen(0, "127.0.0.1", resolve); });
  const address = listener.address();
  if (!address || typeof address === "string") throw new Error("No loopback test port.");
  await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  return address.port;
}

function poolFor(name: string) {
  const value = process.env[name];
  if (!value) throw new Error("Missing disposable test database setting " + name);
  return new Pool({ connectionString: value, options: "-c search_path=ota,public", max: 4 });
}

integration("OTA vertical slice over HTTP and PostgreSQL", () => {
  it("registers two isolated apps, verifies signed releases, downloads, activates, reports adoption and rolls back", async () => {
    const adminPool = poolFor("TEST_DATABASE_URL");
    const clientPool = poolFor("TEST_CLIENT_DATABASE_URL");
    const attestationPool = poolFor("TEST_ATTESTATION_DATABASE_URL");
    const migrator = poolFor("TEST_MIGRATOR_DATABASE_URL");
    const tokenAdmin = poolFor("TEST_TOKEN_ADMIN_DATABASE_URL");
    const root = await mkdtemp(join(tmpdir(), "ota-vertical-e2e-"));
    const buildKey = generateKeyPairSync("ed25519");
    const releaseKey = generateKeyPairSync("ed25519");
    const buildKeyId = "build-e2e";
    const releaseKeyId = "release-e2e";
    const buildTrust = new Map<string, PublicKeySet>();
    // Google network/OAuth is replaced only at the decoded-token seam. The real
    // verifier still checks package, certificate, nonce-bound hash and freshness.
    const verdicts = new Map<string, unknown>();
    const googleVerifier = new GooglePlayIntegrityVerifier({
      decoder: { async decode(token) { const value = verdicts.get(token); if (!value) throw new Error("Unknown test verdict"); return value; } },
    });
    const provider = new NativeAttestationProvider({ identities: new PostgresAttestationIdentityResolver(attestationPool), googleVerifier });
    const port = await freePort();
    const origin = "http://127.0.0.1:" + port;
    const store = new FileSystemArtifactStore({ rootDirectory: join(root, "store") });
    const downloads = new SignedArtifactDownloads(store, origin, randomBytes(32), true);
    const server = await buildServer({
      pool: adminPool, clientPool, attestationPool, logger: false,
      clientAttestationVerifier: provider, clientAttestationRegistrationVerifier: provider,
      runtimeDescriptorVerifier: new SignedNitroRuntimeVerifier(buildTrust),
      signer: new Ed25519ReleaseSigner({ getActiveKeyId: async () => releaseKeyId, getPrivateKey: async (id) => id === releaseKeyId ? releaseKey.privateKey : null }),
      artifactStore: store, artifactDownloads: downloads, artifactStorage: new VerifiedArtifactStorage(store, downloads),
    });
    let local: LocalOtaClient | undefined;
    try {
      await applyMigrations(migrator, fileURLToPath(new URL("../migrations/", import.meta.url)));
      await server.listen({ host: "127.0.0.1", port });
      async function request<T>(method: string, path: string, expected: number, token?: string, payload?: unknown, extra: Record<string,string> = {}): Promise<T> {
        const headers = { ...(token ? { authorization: "Bearer " + token } : {}), ...extra };
        const body = payload instanceof Uint8Array ? Buffer.from(payload) : payload === undefined ? undefined : JSON.stringify(payload);
        const response = await fetch(origin + path, { method, headers: { ...(body && !(payload instanceof Uint8Array) ? { "content-type": "application/json" } : {}), ...headers }, body });
        const raw = await response.text();
        if (response.status !== expected) throw new Error(method + " " + path + ": expected " + expected + ", got " + response.status + " " + raw);
        return JSON.parse(raw) as T;
      }
      async function registerTenant(label: string) {
        const id = randomUUID();
        const token = createAdminBearer(id);
        await withTenantTransaction(migrator, id, async (db) => {
          await db.query("INSERT INTO organizations (id,name,slug) VALUES ($1,$2,$3)", [id, label, "e2e-" + id]);
        });
        await withTenantTransaction(tokenAdmin, id, async (db) => {
          await db.query("INSERT INTO api_tokens (id,organization_id,token_hash,name,scopes) VALUES ($1,$2,$3,$4,$5)", [randomUUID(), id, hashAdminBearer(token), "E2E", scopes]);
        });
        const project = await request<{id:string}>("POST", "/api/v1/admin/projects", 201, token, { name: "Mobile", slug: "mobile" });
        const packageName = "com.example.ota." + label;
        const app = await request<Application>("POST", "/api/v1/admin/applications", 201, token, {
          projectId: project.id, name: label, slug: label,
          platforms: [{ platform: "android", applicationIdentifier: packageName, attestationConfig: { signingCertificateSha256: certificate } }],
        });
        buildTrust.set(app.id, new Map([[buildKeyId, buildKey.publicKey]]));
        const fixture = JSON.parse(await readFile(new URL("../../../packages/nitro-adapter/test/fixtures/runtime-input.json", import.meta.url), "utf8"));
        const runtime = createRuntimeDescriptor({
          ...fixture, application: { id: app.id, bundleIdentifier: packageName },
          platform: { ...fixture.platform, os: "android" },
          nativeBuild: { ...fixture.nativeBuild, signing: { profile: "production", teamId: null, applicationIdentifierPrefix: null, packageName, certificateSha256: "sha256:" + certificate } },
        });
        const descriptor = { schemaVersion: 1, applicationId: app.id, runtime, keyId: buildKeyId };
        const signed = { ...descriptor, signature: signPayload(descriptor, buildKeyId, buildKey.privateKey) };
        const base = "/api/v1/admin/applications/" + app.id;
        await request("POST", base + "/runtimes", 201, token, { descriptor: signed });
        const channels = await request<{items:Channel[]}>("GET", base + "/channels", 200, token);
        const channel = channels.items.find((c) => c.platform === "android" && c.environment === "production")!;
        expect(channel).toBeDefined();
        return { id, app, base, token, runtime, packageName, channel, signed };
      }
      const a = await registerTenant("alpha");
      const b = await registerTenant("beta");
      expect(a.app.id).not.toBe(b.app.id);
      await request("GET", b.base + "/releases", 404, a.token);
      await request("POST", b.base + "/runtimes", 404, a.token, { descriptor: a.signed });
      await request("POST", a.base + "/runtimes", 422, a.token, { descriptor: b.signed });
      const wrongRuntime = "sha256:" + "f".repeat(64);
      await request("POST", a.base + "/releases", 404, a.token, { platform: "android", runtimeFingerprint: wrongRuntime, sourceCommit: "bad", buildId: "bad" });

      async function publish(bytes: Buffer, buildId: string): Promise<{ release: Release; deployment: Deployment }> {
        const release = await request<Release>("POST", a.base + "/releases", 201, a.token, { platform: "android", runtimeFingerprint: a.runtime.fingerprint, sourceCommit: "e2e", buildId });
        const digest = hashBytes(bytes);
        const path = a.base + "/releases/" + release.releaseId;
        await request("PUT", path + "/artifacts/" + digest.sha256, 201, a.token, bytes, {
          "content-type": "application/octet-stream", "x-ota-artifact-size": String(digest.size), "x-ota-artifact-kind": "bundle",
          "x-ota-artifact-content-type": "application/vnd.hermes.bytecode",
        });
        const signedManifest = await request<Record<string,unknown>>("POST", path + "/validate", 200, a.token, {});
        const { signature, ...manifest } = signedManifest;
        expect(verifyPayload(manifest, signature, new Map([[releaseKeyId, releaseKey.publicKey]]))).toBe(true);
        const deployment = await request<Deployment>("POST", a.base + "/channels/" + a.channel.id + "/publish", 201, a.token, {
          releaseId: release.releaseId, rolloutPercentage: 100, distributionProfile: "internal", changeClass: "bug-fix",
        });
        return { release, deployment };
      }

      const installationId = "installation-" + randomUUID();
      function proof(challenge: {challengeId:string;nonce:string}, hash: string, packageName: string) {
        const token = randomUUID();
        verdicts.set(token, {
          requestDetails: { requestPackageName: packageName, requestHash: toPlayIntegrityRequestHash(hash), timestampMillis: String(Date.now()) },
          appIntegrity: { packageName, appRecognitionVerdict: "PLAY_RECOGNIZED", certificateSha256Digest: [toPlayIntegrityRequestHash(certificate)] },
        });
        return { schemaVersion: 1 as const, provider: "google-play-integrity" as const, challengeId: challenge.challengeId, nonce: challenge.nonce, token };
      }
      const challenge = () => request<{challengeId:string;nonce:string}>("POST", "/api/v1/client/attestation-challenge", 201, undefined, {});
      async function checkInput(tenant: typeof a, currentReleaseId?: string, fingerprint = tenant.runtime.fingerprint, attestedPackage = tenant.packageName) {
        const c = await challenge();
        const input = UpdateCheckRequestSchema.parse({
          applicationPublicId: tenant.app.publicId, platform: "android", environment: "production", channel: tenant.channel.name,
          runtimeFingerprint: fingerprint, bundleFormat: tenant.runtime.runtime.bundleFormat, installationId,
          ...(currentReleaseId ? { currentReleaseId } : {}),
        });
        return { ...input, attestation: proof(c, computeUpdateCheckRequestHash(input, c.nonce), attestedPackage) };
      }
      async function check(tenant: typeof a, currentReleaseId?: string) {
        return UpdateCheckResponseSchema.parse(await request("POST", "/api/v1/client/update-check", 200, undefined, await checkInput(tenant, currentReleaseId)));
      }
      async function sendEvents(events: ClientEvent[], expected = 200) {
        const c = await challenge();
        const input = ClientEventsBatchRequestSchema.parse({
          schemaVersion: 1, applicationPublicId: a.app.publicId, platform: "android", installationId, events,
          attestation: { schemaVersion: 1, provider: "google-play-integrity", challengeId: c.challengeId, nonce: c.nonce, token: "placeholder" },
        });
        input.attestation = proof(c, computeClientEventsRequestHash(input, c.nonce), a.packageName);
        return request<{accepted:number;duplicates:number}>("POST", "/api/v1/client/events", expected, undefined, input);
      }
      const embedded = Buffer.from("embedded reference bundle");
      const embeddedPath = join(root, "embedded.hbc");
      await writeFile(embeddedPath, embedded, { mode: 0o600 });
      const embeddedDigest = hashBytes(embedded);
      const options = {
        directory: join(root, "client"), identity: {
          applicationPublicId: a.app.publicId, platform: "android" as const, environment: "production", channel: a.channel.name,
          runtimeFingerprint: a.runtime.fingerprint, bundleFormat: a.runtime.runtime.bundleFormat, frameworkId: a.runtime.runtime.hermes.frameworkId, installationId,
        },
        embedded: { source: "embedded" as const, releaseId: "embedded", bundlePath: embeddedPath, runtimeFingerprint: a.runtime.fingerprint, sha256: "sha256:" + embeddedDigest.sha256, size: embeddedDigest.size },
        publicKeys: new Map([[releaseKeyId, releaseKey.publicKey]]),
        allowLoopbackHttp: true,
        async download(authorization: {url:string}) {
          const url = new URL(authorization.url);
          if (url.origin !== origin) throw new Error("Unexpected download origin");
          const response = await fetch(url, { redirect: "error" });
          if (!response.ok) throw new Error("Artifact HTTP failure");
          return new Uint8Array(await response.arrayBuffer());
        },
      };
      local = LocalOtaClient.open(options);
      // Reference bytes exercise the full transport/crypto lifecycle, not Hermes execution.
      const firstBytes = Buffer.from("reference OTA release version 1");
      const first = await publish(firstBytes, "build-1");
      const firstCheck = await check(a);
      expect(firstCheck.status).toBe("update");
      expect((await check(b)).status).toBe("no-update");
      await request("POST", "/api/v1/client/update-check", 409, undefined, await checkInput(a, undefined, wrongRuntime));
      await request("POST", "/api/v1/client/update-check", 401, undefined, await checkInput(a, undefined, a.runtime.fingerprint, b.packageName));
      const replay = await checkInput(a);
      await request("POST", "/api/v1/client/update-check", 200, undefined, replay);
      await request("POST", "/api/v1/client/update-check", 409, undefined, replay);
      await local.verifyAndStageRelease(firstCheck);
      local.activateOnNextLaunch(first.release.releaseId);
      const firstBoot = local.beginBoot();
      expect(firstBoot.source).toBe("pending");
      expect(await readFile(firstBoot.bundle.bundlePath)).toEqual(firstBytes);
      local.confirmStartup(firstBoot.attemptId!, firstBoot.bundle.bundlePath);
      const firstEvents = local.readEvents();
      const accepted = await sendEvents(firstEvents);
      expect(accepted.accepted).toBe(firstEvents.length);
      const retry = await sendEvents(firstEvents);
      expect(retry.duplicates).toBe(firstEvents.length);
      local.acknowledgeEvents(firstEvents.map((event) => event.eventId));

      const secondBytes = Buffer.from("reference OTA release version 2");
      const second = await publish(secondBytes, "build-2");
      const secondCheck = await check(a, first.release.releaseId);
      await local.verifyAndStageRelease(secondCheck);
      local.activateOnNextLaunch(second.release.releaseId);
      const secondBoot = local.beginBoot();
      expect(await readFile(secondBoot.bundle.bundlePath)).toEqual(secondBytes);
      local.confirmStartup(secondBoot.attemptId!, secondBoot.bundle.bundlePath);
      const secondEvents = local.readEvents();
      await sendEvents(secondEvents);
      local.acknowledgeEvents(secondEvents.map((event) => event.eventId));

      const metrics = await request<{counts:Record<string,number>}>("GET", a.base + "/channels/" + a.channel.id + "/metrics", 200, a.token);
      expect(metrics.counts.startup_confirmed).toBeGreaterThanOrEqual(1);
      const rollback = await request<Deployment>("POST", a.base + "/channels/" + a.channel.id + "/rollback", 201, a.token, { releaseId: first.release.releaseId });
      expect(rollback.sequence).toBeGreaterThan(second.deployment.sequence);
      const rollbackCheck = await check(a, second.release.releaseId);
      await local.verifyAndStageRelease(rollbackCheck);
      local.activateOnNextLaunch(first.release.releaseId);
      const rollbackBoot = local.beginBoot();
      expect(await readFile(rollbackBoot.bundle.bundlePath)).toEqual(firstBytes);
      local.confirmStartup(rollbackBoot.attemptId!, rollbackBoot.bundle.bundlePath);
      expect(local.highestAcceptedSequence).toBe(rollback.sequence);
      const rollbackEvents = local.readEvents();
      await sendEvents(rollbackEvents);
      local.acknowledgeEvents(rollbackEvents.map((event) => event.eventId));
      await expect(local.verifyAndStageRelease(secondCheck)).rejects.toThrow();

      // The same ID with a changed event payload cannot be acknowledged as a duplicate.
      const known = firstEvents.find((event) => event.type === "startup_confirmed")!;
      await sendEvents([{ ...known, type: "startup_failed" }], 409);
      const otherInstallation = "installation-" + randomUUID();
      const unrelated = { ...known, eventId: randomUUID(), installationId: otherInstallation };
      const eventChallenge = await challenge();
      const forged = ClientEventsBatchRequestSchema.parse({ schemaVersion: 1, applicationPublicId: a.app.publicId, platform: "android", installationId: otherInstallation, events: [unrelated],
        attestation: { ...proof(eventChallenge, "0".repeat(64), a.packageName) } });
      forged.attestation = proof(eventChallenge, computeClientEventsRequestHash(forged, eventChallenge.nonce), a.packageName);
      await request("POST", "/api/v1/client/events", 409, undefined, forged);

      local.close();
      local = LocalOtaClient.open(options);
      expect(local.beginBoot().bundle.releaseId).toBe(first.release.releaseId);
      expect(local.highestAcceptedSequence).toBe(rollback.sequence);
      // CLI executable is checked independently by its suite, and against this
      // running service when the workspace build has been produced.
      const cli = fileURLToPath(new URL("../../../packages/cli/dist/bin/ota.js", import.meta.url));
      const processResult = Bun.spawn(["node", cli, "apps", "list", "--json"], {
        env: { ...process.env, OTA_API_URL: origin, OTA_TOKEN: a.token }, stdout: "pipe", stderr: "pipe", cwd: root,
      });
      const output = await new Response(processResult.stdout).text();
      const stderr = await new Response(processResult.stderr).text();
      if (await processResult.exited !== 0) throw new Error("Built CLI failed: " + stderr);
      expect(output).toContain(a.app.id);
      expect(output).not.toContain(b.app.id);
      expect(output).not.toContain(a.token);
    } finally {
      local?.close();
      await server.close();
      await Promise.all([adminPool.end(), clientPool.end(), attestationPool.end(), migrator.end(), tokenAdmin.end()]);
      await rm(root, { recursive: true, force: true });
    }
  }, 60_000);
});
