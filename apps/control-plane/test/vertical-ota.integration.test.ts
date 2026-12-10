import { createHmac, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import { Pool } from "pg";
import { GooglePlayIntegrityVerifier } from "@ota/attestation";
import {
  ClientEventsBatchRequestSchema, UpdateCheckRequestSchema, UpdateCheckResponseSchema,
  type Application, type Channel, type Deployment, type ClientEvent, type Release,
} from "@ota/protocol";
import { createRuntimeDescriptor } from "@ota/nitroui-adapter/runtime-descriptor";
import { hashBytes, verifyPayload, type PublicKeySet } from "@ota/security";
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
      const cli = fileURLToPath(new URL("../../../packages/cli/dist/bin/ota.js", import.meta.url));
      const buildKeyPath = join(root, "build-key.pem");
      await writeFile(buildKeyPath, buildKey.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
      await writeFile(join(root, "ota.config.json"), JSON.stringify({
        version: 1, release: { publicKeys: { [releaseKeyId]: releaseKey.publicKey.export({ type: "spki", format: "pem" }) } },
      }));
      async function runCli<T>(token: string, args: string[], executable = "node"): Promise<T> {
        const child = Bun.spawn([executable, cli, ...args, "--json"], {
          env: { ...process.env, OTA_API_URL: origin, OTA_TOKEN: token, OTA_BUILD_SIGNING_KEY_FILE: buildKeyPath },
          stdout: "pipe", stderr: "pipe", cwd: root,
        });
        const [out, err, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
        if (code !== 0) throw new Error("CLI " + args.slice(0, 2).join(" ") + " failed: " + out + " " + err);
        expect(out).not.toContain(token);
        const result = JSON.parse(out) as { ok: boolean; data: T };
        expect(result.ok).toBe(true);
        return result.data;
      }
      const nitroProject = process.env.NITRO_UI_PROJECT_ROOT;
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
        let runtime = createRuntimeDescriptor({
          ...fixture, application: { id: app.id, bundleIdentifier: packageName },
          platform: { ...fixture.platform, os: "android" },
          nativeBuild: { ...fixture.nativeBuild, signing: { profile: "production", teamId: null, applicationIdentifierPrefix: null, packageName, certificateSha256: "sha256:" + certificate } },
        });
        const nativeDir = join(root, "native-" + label);
        const runtimePath = join(nativeDir, "runtime.json");
        if (nitroProject && label === "alpha") {
          // The fixture signing identity is intentionally not a device certificate.
          // Compile the real project without changing its files or native signing.
          const adapter = fileURLToPath(new URL("../../../packages/nitro-adapter/src/index.ts", import.meta.url));
          const buildOptions = {
            projectRoot: nitroProject, outputDirectory: nativeDir, mode: "native",
            runtime: { applicationId: app.id, bundleIdentifier: packageName, platform: "android",
              architectures: ["arm64-v8a"], minimumOsVersion: "26",
              signing: { profile: "production", packageName, certificateSha256: "sha256:" + certificate },
              nativeBuild: { version: "0.0.0", build: "1" } },
          };
          const child = Bun.spawn(["bun", "-e", "import { buildNitroBundle } from " + JSON.stringify(adapter) +
            "; await buildNitroBundle(" + JSON.stringify(buildOptions) + ");"], { cwd: root, stdout: "pipe", stderr: "pipe" });
          const [out, err, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
          if (code !== 0) throw new Error("Native fixture build failed: " + out + " " + err);
          runtime = JSON.parse(await readFile(runtimePath, "utf8"));
        } else {
          await mkdir(nativeDir);
          await writeFile(runtimePath, JSON.stringify(runtime));
        }
        const envelopePath = join(root, "envelope-" + label + ".json");
        await runCli(token, ["runtime", "sign", runtimePath, buildKeyId, envelopePath]);
        const signed = JSON.parse(await readFile(envelopePath, "utf8"));
        const base = "/api/v1/admin/applications/" + app.id;
        await runCli(token, ["runtime", "register", envelopePath]);
        const channels = await runCli<{items:Channel[]}>(token, ["channels", "list", app.id]);
        const channel = channels.items.find((c) => c.platform === "android" && c.environment === "production")!;
        expect(channel).toBeDefined();
        return { id, app, base, token, runtime, packageName, channel, signed, runtimePath, nativeDir };
      }
      const a = await registerTenant("alpha");
      const b = await registerTenant("beta");
      expect(a.app.id).not.toBe(b.app.id);
      await request("GET", b.base + "/releases", 404, a.token);
      await request("POST", b.base + "/runtimes", 404, a.token, { descriptor: a.signed });
      await request("POST", a.base + "/runtimes", 422, a.token, { descriptor: b.signed });
      const wrongRuntime = "sha256:" + "f".repeat(64);
      await request("POST", a.base + "/releases", 404, a.token, { platform: "android", runtimeFingerprint: wrongRuntime, sourceCommit: "bad", buildId: "bad" });

      async function publish(bytes: Buffer, buildId: string, buildDirectory?: string): Promise<{ release: Release; deployment: Deployment }> {
        const releaseDir = join(root, "release-" + buildId);
        const digest = hashBytes(bytes);
        const artifactPath = join(releaseDir, "sha256", digest.sha256.slice(0, 2), digest.sha256);
        if (buildDirectory) {
          await runCli(a.token, ["release", "prepare", buildDirectory, releaseDir]);
          expect(hashBytes(await readFile(artifactPath))).toEqual(digest);
        } else {
          await mkdir(dirname(artifactPath), { recursive: true });
          await writeFile(artifactPath, bytes);
        }
        const release = await runCli<Release>(a.token, ["release", "create", a.app.id, a.runtimePath, "e2e", buildId]);
        await runCli(a.token, ["release", "upload", a.app.id, release.releaseId, artifactPath, "bundle", "application/vnd.hermes.bytecode"]);
        await runCli(a.token, ["release", "finalize", a.app.id, release.releaseId, releaseDir]);
        await runCli(a.token, ["release", "validate", releaseDir]);
        const signedManifest = JSON.parse(await readFile(join(releaseDir, "manifest.json"), "utf8"));
        const { signature, ...manifest } = signedManifest;
        expect(verifyPayload(manifest, signature, new Map([[releaseKeyId, releaseKey.publicKey]]))).toBe(true);
        const deployment = await runCli<Deployment>(a.token, ["channels", "publish", a.app.id, a.channel.id, release.releaseId, "100", "internal", "bug-fix"]);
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
      async function checkInput(tenant: typeof a, currentReleaseId?: string, fingerprint = tenant.runtime.fingerprint, attestedPackage = tenant.packageName, installation = installationId) {
        const c = await challenge();
        const input = UpdateCheckRequestSchema.parse({
          applicationPublicId: tenant.app.publicId, platform: "android", environment: "production", channel: tenant.channel.name,
          runtimeFingerprint: fingerprint, bundleFormat: tenant.runtime.runtime.bundleFormat, installationId: installation,
          ...(currentReleaseId ? { currentReleaseId } : {}),
        });
        return { ...input, attestation: proof(c, computeUpdateCheckRequestHash(input, c.nonce), attestedPackage) };
      }
      async function check(tenant: typeof a, currentReleaseId?: string, installation = installationId) {
        return UpdateCheckResponseSchema.parse(await request("POST", "/api/v1/client/update-check", 200, undefined, await checkInput(tenant, currentReleaseId, tenant.runtime.fingerprint, tenant.packageName, installation)));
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
      // The default CI fixture exercises distinct bytes; an installed NitroUI
      // project additionally compiles and packages real HBC through the CLI.
      const firstBytes = nitroProject ? await readFile(join(a.nativeDir, "main.hbc")) : Buffer.from("reference OTA release version 1");
      const first = await publish(firstBytes, "build-1", nitroProject ? a.nativeDir : undefined);
      // Use the persisted salt to select three reproducible boundary cohorts.
      // Test through HTTP, with a fresh nonce for every check, rather than calling
      // the server's eligibility helper or accepting a probabilistic sample.
      const salt = await withTenantTransaction(adminPool, a.id, async (db) => {
        const result = await db.query<{ rollout_salt: Buffer }>(
          "SELECT rollout_salt FROM deployments WHERE organization_id=$1 AND id=$2",
          [a.id, first.deployment.id],
        );
        if (!result.rows[0]) throw new Error("Missing initial rollout salt");
        return result.rows[0].rollout_salt;
      });
      const cohorts: (string | undefined)[] = [undefined, undefined, undefined];
      for (let index = 0; index < 10000 && cohorts.some(id => !id); index++) {
        const id = "test-rollout-installation-" + index;
        const bucket = createHmac("sha256", salt).update(id, "utf8").digest().readUInt32BE(0) % 100;
        const group = bucket < 30 ? 0 : bucket < 60 ? 1 : 2;
        cohorts[group] ??= id;
      }
      if (cohorts.some(id => !id)) throw new Error("Could not select deterministic test cohorts");
      const [early, middle, late] = cohorts as [string, string, string];
      const rollout = (percentage: number) => runCli<Deployment>(a.token, ["rollout", "set", a.app.id, a.channel.id, String(percentage), "false"]);
      const zero = await rollout(0);
      expect((await check(a, undefined, early)).status).toBe("no-update");
      const thirty = await rollout(30);
      expect(thirty.sequence).toBeGreaterThan(zero.sequence);
      const earlyFirst = await check(a, undefined, early);
      const earlyRepeat = await check(a, undefined, early);
      expect(earlyFirst.status).toBe("update");
      expect(earlyRepeat.status).toBe("update");
      if (earlyFirst.status === "update" && earlyRepeat.status === "update") {
        expect(earlyFirst.deployment.deploymentId).toBe(earlyRepeat.deployment.deploymentId);
      }
      expect((await check(a, undefined, middle)).status).toBe("no-update");
      expect((await check(a, undefined, late)).status).toBe("no-update");
      const sixty = await rollout(60);
      expect(sixty.sequence).toBeGreaterThan(thirty.sequence);
      expect((await check(a, undefined, early)).status).toBe("update");
      expect((await check(a, undefined, middle)).status).toBe("update");
      expect((await check(a, undefined, late)).status).toBe("no-update");
      const paused = await runCli<Deployment>(a.token, ["rollout", "set", a.app.id, a.channel.id, "100", "true"]);
      expect(paused.rolloutPaused).toBe(true);
      expect((await check(a)).status).toBe("no-update");
      const resumed = await runCli<Deployment>(a.token, ["rollout", "set", a.app.id, a.channel.id, "100", "false"]);
      expect(resumed.sequence).toBeGreaterThan(paused.sequence);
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

      const otaDir = join(root, "ota-build");
      if (nitroProject) {
        await runCli(a.token, ["build", nitroProject, a.runtimePath, otaDir], "bun");
      }
      const secondBytes = nitroProject ? await readFile(join(otaDir, "main.hbc")) : Buffer.from("reference OTA release version 2");
      const second = await publish(secondBytes, "build-2", nitroProject ? otaDir : undefined);
      expect(second.release.releaseId).not.toBe(first.release.releaseId);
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
      const rollback = await runCli<Deployment>(a.token, ["rollback", a.app.id, a.channel.id, first.release.releaseId]);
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
      const apps = await runCli<unknown>(a.token, ["apps", "list"]);
      expect(JSON.stringify(apps)).toContain(a.app.id);
      expect(JSON.stringify(apps)).not.toContain(b.app.id);
      const releases = await runCli<{items:Release[]}>(a.token, ["release", "list", a.app.id]);
      expect(releases.items.map(item => item.releaseId)).toContain(first.release.releaseId);
      await runCli(a.token, ["channels", "deployments", a.app.id, a.channel.id]);
      await runCli(a.token, ["channels", "metrics", a.app.id, a.channel.id]);
    } finally {
      local?.close();
      await server.close();
      await Promise.all([adminPool.end(), clientPool.end(), attestationPool.end(), migrator.end(), tokenAdmin.end()]);
      await rm(root, { recursive: true, force: true });
    }
  }, 240_000);
});
