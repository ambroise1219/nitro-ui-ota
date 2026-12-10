import { describe, expect, test } from "bun:test";
import { PutObjectCommand, HeadObjectCommand, GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { generateKeyPairSync } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import {
  hashBytes,
  signPayload,
  verifyArtifact,
  verifyPayload,
} from "../../security/src/index.ts";
import {
  ArtifactConflictError,
  ArtifactIntegrityError,
  FileSystemArtifactStore,
  S3ArtifactStore,
  writeVerifiedArtifactToFile,
} from "../src/index.js";

async function readAll(source: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of source) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

function createKeyPair() {
  const pair = generateKeyPairSync("ed25519");
  return { privateKey: pair.privateKey, publicKey: pair.publicKey };
}

describe("filesystem artifact store", () => {
  test("rejects traversal digests and symlinked storage directories", async () => {
    const directory = await mkdtemp(join(tmpdir(), "ota-storage-path-test-"));
    const root = join(directory, "store");
    const outside = join(directory, "outside");
    const store = new FileSystemArtifactStore({ rootDirectory: root });

    try {
      await expect(store.head("../../etc/passwd")).rejects.toThrow();
      await expect(
        store.put({ body: Buffer.from("x"), sha256: "../etc/passwd", size: 1 }),
      ).rejects.toThrow();

      await mkdir(root, { recursive: true });
      await mkdir(outside, { recursive: true });
      await symlink(outside, join(root, "sha256"), "dir");

      const bytes = Buffer.from("artifact");
      const digest = hashBytes(bytes);
      await expect(store.put({ body: bytes, ...digest })).rejects.toBeInstanceOf(ArtifactIntegrityError);
      expect(await readdir(outside)).toEqual([]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test("publishes atomically without overwriting and cleans partial writes", async () => {
    const directory = await mkdtemp(join(tmpdir(), "ota-storage-immutable-test-"));
    const root = join(directory, "store");
    const store = new FileSystemArtifactStore({ rootDirectory: root });
    const bytes = Buffer.from("immutable artifact");
    const digest = hashBytes(bytes);

    try {
      await mkdir(root, { recursive: true });
      await chmod(root, 0o755);
      await expect(store.head(digest.sha256)).rejects.toBeInstanceOf(ArtifactIntegrityError);
      expect((await stat(root)).mode & 0o777).toBe(0o755);
      await chmod(root, 0o700);
      const first = await store.put({ body: bytes, ...digest, contentType: "application/octet-stream" });
      expect((await stat(root)).mode & 0o777).toBe(0o700);
      expect((await stat(join(root, "sha256"))).mode & 0o777).toBe(0o700);
      expect((await stat(join(root, "sha256", digest.sha256.slice(0, 2)))).mode & 0o777).toBe(0o700);
      const duplicate = await store.put({ body: bytes, ...digest });
      expect(duplicate.key).toBe(first.key);

      const objectPath = join(root, first.key);
      await chmod(objectPath, 0o600);
      await writeFile(objectPath, "externally altered");
      await expect(store.put({ body: bytes, ...digest })).rejects.toBeInstanceOf(ArtifactConflictError);
      expect(await readFile(objectPath, "utf8")).toBe("externally altered");

      const partialStore = new FileSystemArtifactStore({ rootDirectory: join(directory, "partial-store") });
      async function* brokenBody() {
        yield Buffer.from("partial");
        throw new Error("upstream stream failed");
      }
      const partialDigest = hashBytes(Buffer.from("partial"));
      await expect(
        partialStore.put({ body: Readable.from(brokenBody()), sha256: partialDigest.sha256, size: 100 }),
      ).rejects.toThrow("upstream stream failed");
      expect(await readdir(join(directory, "partial-store", ".tmp"))).toEqual([]);
      expect(await partialStore.head(partialDigest.sha256)).toBeNull();

      await expect(
        partialStore.put({ body: Buffer.from("wrong"), sha256: partialDigest.sha256, size: 5 }),
      ).rejects.toBeInstanceOf(ArtifactIntegrityError);
      await expect(
        partialStore.put({
          body: Buffer.from("short"),
          sha256: hashBytes(Buffer.from("short")).sha256,
          size: 6,
        }),
      ).rejects.toBeInstanceOf(ArtifactIntegrityError);
      expect(await readdir(join(directory, "partial-store", ".tmp"))).toEqual([]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test("signs, stores, retrieves and verifies a release artifact end to end", async () => {
    const directory = await mkdtemp(join(tmpdir(), "ota-storage-e2e-"));
    const store = new FileSystemArtifactStore({ rootDirectory: join(directory, "artifacts") });
    const keys = createKeyPair();
    const artifact = Buffer.from("HBC release artifact bytes\n", "utf8");
    const digest = hashBytes(artifact);
    const manifest = {
      schemaVersion: 1,
      releaseId: "rel_e2e_001",
      keyId: "release-key-e2e",
      artifact: { sha256: digest.sha256, size: digest.size },
    };
    const signature = signPayload(manifest, "release-key-e2e", keys.privateKey);

    try {
      await store.put({ body: artifact, ...digest, contentType: "application/vnd.hermes.bytecode" });
      const retrieved = await readAll(await store.get(digest.sha256));

      expect(await verifyArtifact(Readable.from([retrieved]), digest)).toBe(true);
      expect(verifyPayload(manifest, signature, new Map([["release-key-e2e", keys.publicKey]]))).toBe(true);
      expect(await verifyArtifact(Readable.from([Buffer.from("tampered")]), digest)).toBe(false);

      const stagedPath = join(directory, "verified.hbc");
      await writeVerifiedArtifactToFile(Readable.from([retrieved]), stagedPath, digest);
      expect(await readFile(stagedPath)).toEqual(artifact);
      await expect(
        writeVerifiedArtifactToFile(Readable.from([retrieved]), stagedPath, digest),
      ).rejects.toBeInstanceOf(ArtifactConflictError);
      await expect(
        writeVerifiedArtifactToFile(Readable.from([Buffer.from("tampered")]), join(directory, "bad.hbc"), digest),
      ).rejects.toBeInstanceOf(ArtifactIntegrityError);
      const prematurelyClosed = new Readable({
        read() {
          this.push(Buffer.from("partial"));
          this.destroy();
        },
      });
      await expect(
        writeVerifiedArtifactToFile(prematurelyClosed, join(directory, "truncated.hbc"), digest),
      ).rejects.toBeInstanceOf(ArtifactIntegrityError);
      expect(await readdir(directory)).not.toContain("truncated.hbc");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

interface FakeObject {
  body: Buffer;
  sha256: string;
  size: number;
  contentType?: string;
}

class FakeS3Client {
  readonly commands: Array<PutObjectCommand | HeadObjectCommand | GetObjectCommand> = [];
  readonly objects = new Map<string, FakeObject>();

  async send(command: PutObjectCommand | HeadObjectCommand | GetObjectCommand): Promise<any> {
    this.commands.push(command);
    const input = command.input;
    const objectId = `${input.Bucket}/${input.Key}`;

    if (command instanceof PutObjectCommand) {
      if (this.objects.has(objectId)) {
        throw Object.assign(new Error("conditional write failed"), {
          name: "PreconditionFailed",
          $metadata: { httpStatusCode: 412 },
        });
      }

      const bytes = await readAll(input.Body as AsyncIterable<Uint8Array>);
      const expectedChecksum = input.ChecksumSHA256;
      const actualChecksum = Buffer.from(hashBytes(bytes).sha256, "hex").toString("base64");
      if (bytes.length !== input.ContentLength || actualChecksum !== expectedChecksum) {
        throw new Error("fake S3 rejected invalid checksum or content length");
      }

      this.objects.set(objectId, {
        body: bytes,
        sha256: input.Metadata?.sha256 ?? "",
        size: Number(input.Metadata?.size),
        ...(input.ContentType ? { contentType: input.ContentType } : {}),
      });
      return { ChecksumSHA256: actualChecksum };
    }

    const stored = this.objects.get(objectId);
    if (!stored) {
      throw Object.assign(new Error("missing object"), {
        name: "NotFound",
        $metadata: { httpStatusCode: 404 },
      });
    }

    const checksum = Buffer.from(stored.sha256, "hex").toString("base64");
    if (command instanceof HeadObjectCommand) {
      return {
        ContentLength: stored.size,
        Metadata: { sha256: stored.sha256, size: String(stored.size) },
        ChecksumSHA256: checksum,
        ContentType: stored.contentType,
      };
    }

    return {
      ContentLength: stored.size,
      Metadata: { sha256: stored.sha256, size: String(stored.size) },
      ChecksumSHA256: checksum,
      Body: Readable.from([stored.body]),
    };
  }
}

describe("S3-compatible artifact store", () => {
  test("injects the S3 client and sends checksum, size and create-only conditions", async () => {
    const fake = new FakeS3Client();
    const store = new S3ArtifactStore({ client: fake as unknown as S3Client, bucket: "private-ota-artifacts" });
    const body = Buffer.from("s3 artifact payload");
    const digest = hashBytes(body);

    const stored = await store.put({ body, ...digest, contentType: "application/octet-stream" });
    const put = fake.commands.find((command) => command instanceof PutObjectCommand) as PutObjectCommand;

    expect(stored.sha256).toBe(digest.sha256);
    expect(put.input.IfNoneMatch).toBe("*");
    expect(put.input.ChecksumSHA256).toBe(Buffer.from(digest.sha256, "hex").toString("base64"));
    expect(put.input.ContentLength).toBe(body.length);
    expect(put.input.Metadata).toEqual({ sha256: digest.sha256, size: String(body.length) });
    expect(put.input.ACL).toBeUndefined();

    const duplicate = await store.put({ body, ...digest, contentType: "application/octet-stream" });
    expect(duplicate.sha256).toBe(digest.sha256);
    expect(fake.commands.filter((command) => command instanceof PutObjectCommand)).toHaveLength(2);

    const objectId = `private-ota-artifacts/${stored.key}`;
    fake.objects.set(objectId, { body: Buffer.from("changed"), sha256: "0".repeat(64), size: 7 });
    await expect(store.put({ body, ...digest })).rejects.toBeInstanceOf(ArtifactConflictError);
  });

  test("rejects hash/size mismatches before upload and verifies retrieved stream bytes", async () => {
    const fake = new FakeS3Client();
    const store = new S3ArtifactStore({ client: fake as unknown as S3Client, bucket: "private-ota-artifacts" });
    const body = Buffer.from("valid s3 artifact");
    const digest = hashBytes(body);

    await expect(
      store.put({ body: Buffer.from("wrong"), sha256: digest.sha256, size: body.length }),
    ).rejects.toBeInstanceOf(ArtifactIntegrityError);
    await expect(
      store.put({ body, sha256: digest.sha256, size: body.length + 1 }),
    ).rejects.toBeInstanceOf(ArtifactIntegrityError);
    expect(fake.commands).toHaveLength(0);

    await store.put({ body, ...digest });
    const retrieved = await readAll(await store.get(digest.sha256));
    expect(retrieved).toEqual(body);

    const objectId = `private-ota-artifacts/sha256/${digest.sha256.slice(0, 2)}/${digest.sha256}`;
    fake.objects.set(objectId, { body: Buffer.from("tampered"), sha256: digest.sha256, size: body.length });
    await expect(readAll(await store.get(digest.sha256))).rejects.toBeInstanceOf(ArtifactIntegrityError);
  });
});
