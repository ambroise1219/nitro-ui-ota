import { createHash, timingSafeEqual } from "node:crypto";
import { createReadStream } from "node:fs";

export interface ArtifactDigest {
  readonly sha256: string;
  readonly size: number;
}

export interface HashOptions {
  readonly maxBytes?: number;
}

export interface ExpectedArtifactDigest {
  readonly sha256: string;
  readonly size: number;
}

export class ByteLengthLimitError extends Error {
  constructor(maxBytes: number) {
    super(`Stream exceeds the configured ${maxBytes}-byte limit`);
    this.name = "ByteLengthLimitError";
  }
}

function assertMaxBytes(maxBytes: number | undefined): void {
  if (maxBytes !== undefined && (!Number.isSafeInteger(maxBytes) || maxBytes < 0)) {
    throw new TypeError("maxBytes must be a non-negative safe integer");
  }
}

function isValidExpectedDigest(expected: ExpectedArtifactDigest): boolean {
  return (
    typeof expected.sha256 === "string" &&
    /^[a-f0-9]{64}$/.test(expected.sha256) &&
    Number.isSafeInteger(expected.size) &&
    expected.size >= 0
  );
}

export function hashBytes(bytes: Uint8Array): ArtifactDigest {
  const hash = createHash("sha256").update(bytes).digest("hex");
  return { sha256: hash, size: bytes.byteLength };
}

/** Hash an async byte stream without buffering the complete artifact in memory. */
export async function hashStream(
  source: AsyncIterable<Uint8Array>,
  options: HashOptions = {},
): Promise<ArtifactDigest> {
  assertMaxBytes(options.maxBytes);
  if (!source || typeof source[Symbol.asyncIterator] !== "function") {
    throw new TypeError("A byte stream is required");
  }

  const hash = createHash("sha256");
  let size = 0;

  for await (const chunk of source) {
    if (!(chunk instanceof Uint8Array)) throw new TypeError("Artifact streams must yield Uint8Array chunks");
    size += chunk.byteLength;
    if (!Number.isSafeInteger(size)) throw new RangeError("Artifact byte length exceeds the safe integer range");
    if (options.maxBytes !== undefined && size > options.maxBytes) {
      throw new ByteLengthLimitError(options.maxBytes);
    }
    hash.update(chunk);
  }

  return { sha256: hash.digest("hex"), size };
}

/** Hash a file using a streaming read. */
export async function hashFile(filePath: string, options: HashOptions = {}): Promise<ArtifactDigest> {
  return hashStream(createReadStream(filePath), options);
}

/** Compare a stream to the digest and exact byte length declared by a signed manifest. */
export async function verifyArtifact(
  source: AsyncIterable<Uint8Array>,
  expected: ExpectedArtifactDigest,
): Promise<boolean> {
  if (!isValidExpectedDigest(expected)) return false;

  try {
    const actual = await hashStream(source, { maxBytes: expected.size });
    const expectedHash = Buffer.from(expected.sha256, "hex");
    const actualHash = Buffer.from(actual.sha256, "hex");
    return actual.size === expected.size && timingSafeEqual(actualHash, expectedHash);
  } catch (error) {
    if (error instanceof ByteLengthLimitError) return false;
    throw error;
  }
}
