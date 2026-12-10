import { createHash, timingSafeEqual } from "node:crypto";
import { createWriteStream } from "node:fs";
import { link, mkdtemp, rm } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable, Transform, type TransformCallback } from "node:stream";
import type { ArtifactBody, PutArtifactInput } from "./types.js";
import { ArtifactConflictError, ArtifactIntegrityError } from "./types.js";
import { makeReadOnlyAndSyncFile, syncDirectory } from "./durability.js";

export interface VerifiedWriteResult {
  readonly sha256: string;
  readonly size: number;
}

export async function hashReadable(source: AsyncIterable<Uint8Array>): Promise<VerifiedWriteResult> {
  const hash = createHash("sha256");
  let size = 0;

  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array)) throw new ArtifactIntegrityError("Artifact stream must yield byte chunks");
    size += chunk.byteLength;
    if (!Number.isSafeInteger(size)) throw new ArtifactIntegrityError("Artifact byte length exceeds the safe integer range");
    hash.update(chunk);
  }

  return { sha256: hash.digest("hex"), size };
}

export function assertSha256(sha256: string): void {
  if (!/^[a-f0-9]{64}$/.test(sha256)) {
    throw new TypeError("sha256 must be a lowercase 64-character hexadecimal digest");
  }
}

export function assertPutInput(input: PutArtifactInput): void {
  assertSha256(input.sha256);
  if (!Number.isSafeInteger(input.size) || input.size < 0) {
    throw new TypeError("size must be a non-negative safe integer");
  }
  if (
    input.contentType !== undefined &&
    (input.contentType.length === 0 || input.contentType.length > 255 || /[\r\n\0]/.test(input.contentType))
  ) {
    throw new TypeError("contentType must be a non-empty value of at most 255 characters");
  }
}

export function objectKeyForSha256(sha256: string): string {
  assertSha256(sha256);
  return `sha256/${sha256.slice(0, 2)}/${sha256}`;
}

export function toReadable(body: ArtifactBody): Readable {
  if (body instanceof Readable) return body;
  if (body instanceof Uint8Array) return Readable.from([body]);
  if (body && typeof body[Symbol.asyncIterator] === "function") return Readable.from(body);
  throw new TypeError("Artifact body must be bytes or an async iterable of bytes");
}

class DigestTransform extends Transform {
  private readonly hash = createHash("sha256");
  private byteLength = 0;

  constructor(private readonly expectedSize: number) {
    super();
  }

  override _transform(chunk: unknown, _encoding: BufferEncoding, callback: TransformCallback): void {
    if (!(chunk instanceof Uint8Array)) {
      callback(new ArtifactIntegrityError("Artifact stream must yield byte chunks"));
      return;
    }

    this.byteLength += chunk.byteLength;
    if (!Number.isSafeInteger(this.byteLength) || this.byteLength > this.expectedSize) {
      callback(new ArtifactIntegrityError("Artifact exceeds its declared byte length"));
      return;
    }

    this.hash.update(chunk);
    callback(null, chunk);
  }

  digest(): VerifiedWriteResult {
    return { sha256: this.hash.digest("hex"), size: this.byteLength };
  }
}

export async function writeAndVerify(input: PutArtifactInput, filePath: string): Promise<VerifiedWriteResult> {
  assertPutInput(input);
  const verifier = new DigestTransform(input.size);

  await pipeline(
    toReadable(input.body),
    verifier,
    createWriteStream(filePath, { flags: "wx", mode: 0o600 }),
  );

  const actual = verifier.digest();
  const expectedHash = Buffer.from(input.sha256, "hex");
  const actualHash = Buffer.from(actual.sha256, "hex");

  if (actual.size !== input.size || !timingSafeEqual(actualHash, expectedHash)) {
    throw new ArtifactIntegrityError("Artifact SHA-256 or byte length does not match the declared values");
  }

  return actual;
}

export function createVerifyingStream(source: Readable, expected: { sha256: string; size: number }): Readable {
  assertSha256(expected.sha256);
  if (!Number.isSafeInteger(expected.size) || expected.size < 0) {
    throw new TypeError("Expected artifact size must be a non-negative safe integer");
  }

  const hash = createHash("sha256");
  let size = 0;
  const verifier = new Transform({
    transform(chunk: unknown, _encoding: BufferEncoding, callback: TransformCallback) {
      if (!(chunk instanceof Uint8Array)) {
        callback(new ArtifactIntegrityError("Retrieved artifact stream yielded a non-byte chunk"));
        return;
      }

      size += chunk.byteLength;
      if (!Number.isSafeInteger(size) || size > expected.size) {
        callback(new ArtifactIntegrityError("Retrieved artifact exceeds its declared byte length"));
        return;
      }

      hash.update(chunk);
      callback(null, chunk);
    },
    flush(callback) {
      const actualHash = hash.digest();
      const expectedHash = Buffer.from(expected.sha256, "hex");
      if (size !== expected.size || !timingSafeEqual(actualHash, expectedHash)) {
        callback(new ArtifactIntegrityError("Retrieved artifact SHA-256 or byte length does not match"));
        return;
      }
      callback();
    },
  });

  source.on("error", (error) => verifier.destroy(error));
  verifier.on("error", () => source.destroy());
  source.on("close", () => {
    if (!source.readableEnded && !verifier.destroyed) {
      verifier.destroy(new ArtifactIntegrityError("Artifact stream closed before end-of-stream"));
    }
  });
  verifier.on("close", () => {
    if (!source.destroyed && !source.readableEnded) source.destroy();
  });
  source.pipe(verifier);
  return verifier;
}

/**
 * Persist a downloaded artifact and resolve only after its complete stream has
 * passed SHA-256 and byte-length verification. Publication is atomic and create-only.
 */
export async function writeVerifiedArtifactToFile(
  source: Readable,
  destinationPath: string,
  expected: { sha256: string; size: number },
): Promise<void> {
  const destination = resolve(destinationPath);
  const name = basename(destination);
  if (!name || name === "." || name === "..") throw new TypeError("A destination file path is required");

  const temporaryDirectory = await mkdtemp(join(dirname(destination), `.${name}.ota-`));
  const temporaryFile = join(temporaryDirectory, "payload");

  try {
    await pipeline(
      createVerifyingStream(source, expected),
      createWriteStream(temporaryFile, { flags: "wx", mode: 0o600 }),
    );
    await makeReadOnlyAndSyncFile(temporaryFile);

    try {
      await link(temporaryFile, destination);
      await syncDirectory(dirname(destination));
    } catch (error) {
      if (isErrorCode(error, "EEXIST")) {
        throw new ArtifactConflictError("Verified artifact destination already exists and cannot be overwritten");
      }
      throw error;
    }
  } finally {
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
}

function isErrorCode(error: unknown, code: string): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === code;
}
