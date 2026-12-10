import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import {
  ByteLengthLimitError,
  canonicalizeJson,
  hashBytes,
  hashFile,
  hashStream,
  importPublicKey,
  signPayload,
  verifyArtifact,
  verifyPayload,
} from "../src/index.js";

function createKeyPair() {
  const pair = generateKeyPairSync("ed25519");
  return {
    privateKey: pair.privateKey,
    privatePem: pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    publicKey: pair.publicKey,
    publicPem: pair.publicKey.export({ format: "pem", type: "spki" }).toString(),
  };
}

describe("canonical JSON and Ed25519 signatures", () => {
  test("signs RFC 8785 bytes and verifies equivalent property ordering and numeric edge cases", () => {
    const keys = createKeyPair();
    const first = {
      z: "last",
      unicode: "café 🧪",
      numbers: [1e-7, 1e21, -0, 0.000001, Number.MAX_SAFE_INTEGER],
      nested: { omega: true, alpha: "first" },
    };
    const reordered = {
      nested: { alpha: "first", omega: true },
      numbers: [1e-7, 1e21, 0, 0.000001, Number.MAX_SAFE_INTEGER],
      unicode: "café 🧪",
      z: "last",
    };

    const signature = signPayload(first, "release-key-2026-01", keys.privatePem);

    expect(signature.algorithm).toBe("Ed25519");
    expect(signature.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(verifyPayload(reordered, signature, new Map([[signature.keyId, keys.publicPem]]))).toBe(true);
    expect(canonicalizeJson(first).toString("utf8")).toBe(canonicalizeJson(reordered).toString("utf8"));
    expect(canonicalizeJson({ z: 0, a: -0 }).toString("utf8")).toBe('{"a":0,"z":0}');
  });

  test("fails closed for tampering, unknown keys, malformed signatures and invalid JSON values", () => {
    const keys = createKeyPair();
    const otherKeys = createKeyPair();
    const payload = { releaseId: "rel_123", runtime: { fingerprint: "sha256:abc" } };
    const signature = signPayload(payload, "release-key-1", keys.privateKey);
    const keySet = new Map([["release-key-1", keys.publicKey]]);

    expect(verifyPayload({ ...payload, releaseId: "rel_tampered" }, signature, keySet)).toBe(false);
    expect(verifyPayload(payload, signature, new Map([["release-key-1", otherKeys.publicKey]]))).toBe(false);
    expect(verifyPayload(payload, signature, new Map())).toBe(false);
    expect(verifyPayload(payload, { ...signature, signature: "%%%" }, keySet)).toBe(false);
    expect(
      verifyPayload(
        payload,
        { ...signature, signature: Buffer.alloc(64).toString("base64url") },
        keySet,
      ),
    ).toBe(false);
    expect(verifyPayload({ invalid: Number.POSITIVE_INFINITY }, signature, keySet)).toBe(false);
    expect(verifyPayload({ invalid: undefined }, signature, keySet)).toBe(false);
    expect(verifyPayload({ ...payload, keyId: "another-key" }, signature, keySet)).toBe(false);

    expect(() => signPayload({ invalid: undefined }, "release-key-1", keys.privateKey)).toThrow();
    expect(() => signPayload({ keyId: "another-key" }, "release-key-1", keys.privateKey)).toThrow();
    expect(() => canonicalizeJson({ invalid: Number.NaN })).toThrow();
    expect(() => canonicalizeJson({ value: "\ud800" })).toThrow();

    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(() => canonicalizeJson(circular)).toThrow();
  });

  test("accepts PKCS8 KeyObjects and rejects non-Ed25519 or public signing keys", () => {
    const keys = createKeyPair();
    const payload = { schemaVersion: 1 };
    const signature = signPayload(payload, "release-key-1", keys.privateKey);

    expect(verifyPayload(payload, signature, new Map([["release-key-1", keys.publicKey]]))).toBe(true);
    expect(importPublicKey(keys.publicPem).asymmetricKeyType).toBe("ed25519");
    expect(() => signPayload(payload, "release-key-1", keys.publicKey)).toThrow();
    expect(() => importPublicKey(keys.privatePem)).toThrow();
    expect(() => signPayload(payload, "release key", keys.privateKey)).toThrow();
  });

  test("does not let inherited toJSON methods alter the signed JSON value", () => {
    const objectDescriptor = Object.getOwnPropertyDescriptor(Object.prototype, "toJSON");
    const arrayDescriptor = Object.getOwnPropertyDescriptor(Array.prototype, "toJSON");

    try {
      Object.defineProperty(Object.prototype, "toJSON", {
        configurable: true,
        value: () => ({ injected: true }),
      });
      Object.defineProperty(Array.prototype, "toJSON", {
        configurable: true,
        value: () => ["injected"],
      });

      expect(canonicalizeJson({ nested: [1, 2], stable: true }).toString("utf8")).toBe(
        '{"nested":[1,2],"stable":true}',
      );
    } finally {
      if (objectDescriptor) Object.defineProperty(Object.prototype, "toJSON", objectDescriptor);
      else Reflect.deleteProperty(Object.prototype, "toJSON");
      if (arrayDescriptor) Object.defineProperty(Array.prototype, "toJSON", arrayDescriptor);
      else Reflect.deleteProperty(Array.prototype, "toJSON");
    }
  });
});

describe("SHA-256 artifact integrity", () => {
  test("hashes bytes, streams and files with the same digest and exact length", async () => {
    const bytes = Buffer.from("OTA artifact payload 🧪", "utf8");
    const fromBytes = hashBytes(bytes);
    const fromStream = await hashStream(Readable.from([bytes.subarray(0, 5), bytes.subarray(5)]));
    const directory = await mkdtemp(join(tmpdir(), "ota-security-test-"));

    try {
      const filePath = join(directory, "artifact.bin");
      await writeFile(filePath, bytes);
      const fromFile = await hashFile(filePath);

      expect(fromStream).toEqual(fromBytes);
      expect(fromFile).toEqual(fromBytes);
      expect(await verifyArtifact(Readable.from([bytes]), fromBytes)).toBe(true);
      expect(await verifyArtifact(Readable.from([bytes]), { ...fromBytes, size: bytes.length + 1 })).toBe(false);
      expect(await verifyArtifact(Readable.from([Buffer.from("altered")]), fromBytes)).toBe(false);
      expect(await verifyArtifact(Readable.from([bytes]), { ...fromBytes, sha256: "not-a-hash" })).toBe(false);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test("enforces streaming byte limits before accepting oversized input", async () => {
    await expect(
      hashStream(Readable.from([Buffer.alloc(3), Buffer.alloc(3)]), { maxBytes: 5 }),
    ).rejects.toBeInstanceOf(ByteLengthLimitError);
  });
});
