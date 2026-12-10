import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Fastify from "fastify";
import { describe, expect, it } from "bun:test";
import { createRuntimeDescriptor } from "@ota/nitroui-adapter/runtime-descriptor";
import { hashBytes, signPayload } from "@ota/security";
import { FileSystemArtifactStore } from "@ota/storage";
import { SignedNitroRuntimeVerifier, parseRuntimeTrust } from "../src/runtime-verifier.js";
import { SignedArtifactDownloads, registerArtifactDownloadRoute } from "../src/artifact-downloads.js";
import { createDeliveryDependencies } from "../src/delivery-config.js";

describe("trusted runtime registration", () => {
  it("verifies signed complete descriptors and scopes trust to one application UUID", async () => {
    const appId = randomUUID();
    const otherId = randomUUID();
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const keyId = "build-ci";
    const pem = publicKey.export({ format: "pem", type: "spki" }).toString();
    const verifier = new SignedNitroRuntimeVerifier(parseRuntimeTrust({ [appId]: { [keyId]: pem } }));
    const input = JSON.parse(await readFile(new URL("../../../packages/nitro-adapter/test/fixtures/runtime-input.json", import.meta.url), "utf8"));
    input.application.id = appId;
    const runtime = createRuntimeDescriptor(input);
    const payload = { schemaVersion: 1, applicationId: appId, runtime, keyId };
    const envelope = { ...payload, signature: signPayload(payload, keyId, privateKey) };
    const result = await verifier.verifyAndFingerprint(envelope);
    expect(String(result.fingerprint)).toBe(runtime.fingerprint);
    expect(result.applicationId).toBe(appId);
    expect(String(result.frameworkId)).toBe(runtime.runtime.hermes.frameworkId);
    const changedBuild = { ...runtime, nativeBuild: { ...runtime.nativeBuild, build: "changed" } };
    await expect(verifier.verifyAndFingerprint({ ...envelope, runtime: changedBuild })).rejects.toThrow("Untrusted");
    const crossApp = { ...payload, applicationId: otherId };
    await expect(verifier.verifyAndFingerprint({ ...crossApp, signature: signPayload(crossApp, keyId, privateKey) })).rejects.toThrow("Untrusted");
    const mismatched = { ...payload, runtime: createRuntimeDescriptor({ ...input, application: { ...input.application, id: otherId } }) };
    await expect(verifier.verifyAndFingerprint({ ...mismatched, signature: signPayload(mismatched, keyId, privateKey) })).rejects.toThrow("identity");
    expect(() => parseRuntimeTrust({ [appId]: { [keyId]: privateKey.export({ format: "pem", type: "pkcs8" }).toString() } })).toThrow();
  });
});

describe("artifact capability download", () => {
  it("serves only the signed immutable digest, rejects tampering and expires the capability", async () => {
    const root = await mkdtemp(join(tmpdir(), "ota-artifact-route-"));
    const app = Fastify({ logger: false });
    try {
      const store = new FileSystemArtifactStore({ rootDirectory: root });
      const body = Buffer.from("verified immutable OTA artifact");
      const digest = hashBytes(body);
      const stored = await store.put({ ...digest, body });
      let now = 1_900_000_000_000;
      const provider = new SignedArtifactDownloads(store, "http://127.0.0.1:8080", randomBytes(32), true, () => now);
      registerArtifactDownloadRoute(app, provider);
      const capability = await provider.createDownloadUrl(stored.key, 60);
      const url = new URL(capability.url);
      const path = url.pathname + url.search;
      const result = await app.inject({ method: "GET", url: path });
      expect(result.statusCode).toBe(200);
      expect(result.rawPayload).toEqual(body);
      expect(result.headers["cache-control"]).toBe("private, no-store");
      const otherDigest = "0".repeat(64);
      expect((await app.inject({ method: "GET", url: path.replace(digest.sha256, otherDigest) })).statusCode).toBe(404);
      expect((await app.inject({ method: "GET", url: url.pathname })).statusCode).toBe(404);
      expect((await app.inject({ method: "GET", url: path + "&signature=duplicate" })).statusCode).toBe(404);
      now += 60_000;
      expect((await app.inject({ method: "GET", url: path })).statusCode).toBe(404);
      expect(() => new SignedArtifactDownloads(store, "http://localhost:8080", randomBytes(32))).toThrow();
      expect(() => new SignedArtifactDownloads(store, "https://user:password@example.invalid", randomBytes(32))).toThrow();
    } finally {
      await app.close();
      await rm(root, { force: true, recursive: true });
    }
  });

  it("requires complete explicit operator configuration and protected secret files", async () => {
    const root = await mkdtemp(join(tmpdir(), "ota-delivery-config-"));
    try {
      expect(await createDeliveryDependencies({})).toEqual({});
      await expect(createDeliveryDependencies({ OTA_RELEASE_SIGNING_KEY_ID: "release" })).rejects.toThrow("Missing");
      const keyFile = join(root, "key.pem");
      const { privateKey } = generateKeyPairSync("ed25519");
      await writeFile(keyFile, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o644 });
      await expect(createDeliveryDependencies({ OTA_RELEASE_SIGNING_KEY_ID: "release", OTA_RELEASE_SIGNING_KEY_FILE: keyFile })).rejects.toThrow("only by their owner");
      await chmod(keyFile, 0o600);
      const dependencies = await createDeliveryDependencies({ OTA_RELEASE_SIGNING_KEY_ID: "release", OTA_RELEASE_SIGNING_KEY_FILE: keyFile });
      expect(await dependencies.signer?.getActiveKeyId()).toBe("release");
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });
});
