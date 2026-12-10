import { generateKeyPairSync } from "node:crypto";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hashBytes, verifyPayload } from "@ota/security";
import { FileSystemArtifactStore } from "@ota/storage";
import { describe, expect, it } from "bun:test";
import { Ed25519ReleaseSigner } from "../src/signing.js";
import { VerifiedArtifactStorage } from "../src/storage-adapter.js";

describe("Control Plane security and storage adapters", () => {
  it("signs RFC 8785 payloads with the requested immutable key ID", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const signer = new Ed25519ReleaseSigner({
      getActiveKeyId: async () => "release-key-test",
      getPrivateKey: async (keyId) => keyId === "release-key-test" ? privateKey : null,
    });
    const payload = { keyId: "release-key-test", releaseId: "rel_01JABCDEF0123456789", sequence: 1 };
    const signature = await signer.sign(payload, "release-key-test");

    expect(signature.algorithm).toBe("Ed25519");
    expect(signature.keyId).toBe("release-key-test");
    expect(verifyPayload(payload, signature, new Map([["release-key-test", publicKey]]))).toBe(true);
    expect(verifyPayload({ ...payload, sequence: 2 }, signature, new Map([["release-key-test", publicKey]]))).toBe(false);
  });

  it("checks stored content-addressed bytes before creating a download URL", async () => {
    const root = await mkdtemp(join(tmpdir(), "ota-control-plane-storage-"));
    await chmod(root, 0o700);
    try {
      const store = new FileSystemArtifactStore({ rootDirectory: root });
      const body = Buffer.from("verified OTA bundle bytes");
      const digest = hashBytes(body);
      const metadata = await store.put({
        body,
        sha256: digest.sha256,
        size: digest.size,
        contentType: "application/vnd.hermes.bytecode",
      });
      const requested: string[] = [];
      const storage = new VerifiedArtifactStorage(store, {
        createDownloadUrl: async (key, expiresInSeconds) => {
          requested.push(`${key}:${expiresInSeconds}`);
          return { url: `https://cdn.example.invalid/${key}`, expiresAt: new Date(Date.now() + 60_000).toISOString() };
        },
      });

      const result = await storage.createDownloadUrl({
        storageKey: metadata.key,
        sha256: digest.sha256,
        size: digest.size,
      }, 300);
      expect(result.url).toBe(`https://cdn.example.invalid/${metadata.key}`);
      expect(requested).toEqual([`${metadata.key}:300`]);

      await expect(storage.createDownloadUrl({
        storageKey: metadata.key,
        sha256: digest.sha256,
        size: digest.size + 1,
      }, 300)).rejects.toThrow("missing or its stored metadata");
      expect(requested).toHaveLength(1);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
