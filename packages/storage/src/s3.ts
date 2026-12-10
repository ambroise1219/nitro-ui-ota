import {
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { createReadStream } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import {
  ArtifactConflictError,
  ArtifactIntegrityError,
  ArtifactNotFoundError,
} from "./types.js";
import type { ArtifactBody, ArtifactMetadata, ArtifactStore, PutArtifactInput } from "./types.js";
import {
  assertPutInput,
  createVerifyingStream,
  objectKeyForSha256,
  toReadable,
  writeAndVerify,
} from "./stream.js";

export interface S3ArtifactStoreOptions {
  readonly client: S3Client;
  readonly bucket: string;
}

export class S3ArtifactStore implements ArtifactStore {
  private readonly client: S3Client;
  private readonly bucket: string;

  constructor(options: S3ArtifactStoreOptions) {
    if (!options.client || typeof options.client.send !== "function") {
      throw new TypeError("An initialized AWS SDK v3 S3Client is required");
    }
    if (!options.bucket || options.bucket.trim() !== options.bucket || options.bucket.includes("/")) {
      throw new TypeError("A valid private S3 bucket name is required");
    }
    this.client = options.client;
    this.bucket = options.bucket;
  }

  async put(input: PutArtifactInput): Promise<ArtifactMetadata> {
    assertPutInput(input);
    const key = objectKeyForSha256(input.sha256);
    const checksum = Buffer.from(input.sha256, "hex").toString("base64");
    const temporaryDirectory = await mkdtemp(join(tmpdir(), "ota-s3-artifact-"));
    const temporaryFile = join(temporaryDirectory, "payload");

    try {
      await writeAndVerify(input, temporaryFile);

      try {
        const response = await this.client.send(
          new PutObjectCommand({
            Bucket: this.bucket,
            Key: key,
            Body: createReadStream(temporaryFile),
            ContentLength: input.size,
            ...(input.contentType ? { ContentType: input.contentType } : {}),
            ChecksumSHA256: checksum,
            IfNoneMatch: "*",
            Metadata: {
              sha256: input.sha256,
              size: String(input.size),
            },
          }),
        );

        if (response.ChecksumSHA256 !== undefined && response.ChecksumSHA256 !== checksum) {
          throw new ArtifactIntegrityError("S3 acknowledged a different SHA-256 checksum");
        }
      } catch (error) {
        if (!isConditionalWriteConflict(error)) throw error;

        try {
          const existing = await this.head(input.sha256);
          if (existing && existing.size === input.size) return existing;
        } catch (headError) {
          if (!(headError instanceof ArtifactIntegrityError)) throw headError;
        }

        throw new ArtifactConflictError("An immutable S3 artifact already exists with different content", {
          cause: error,
        });
      }

      const stored = await this.head(input.sha256);
      if (!stored || stored.size !== input.size) {
        throw new ArtifactIntegrityError("S3 did not retain the uploaded artifact with its declared size");
      }
      return stored;
    } finally {
      await rm(temporaryDirectory, { recursive: true, force: true });
    }
  }

  async get(sha256: string): Promise<Readable> {
    const metadata = await this.head(sha256);
    if (!metadata) throw new ArtifactNotFoundError(sha256);

    const response = await this.client.send(
      new GetObjectCommand({
        Bucket: this.bucket,
        Key: objectKeyForSha256(sha256),
        ChecksumMode: "ENABLED",
      }),
    );

    const expectedChecksum = Buffer.from(sha256, "hex").toString("base64");
    if (
      response.ContentLength !== metadata.size ||
      response.Metadata?.sha256 !== sha256 ||
      response.ChecksumSHA256 !== expectedChecksum ||
      !response.Body
    ) {
      throw new ArtifactIntegrityError("S3 returned artifact metadata or checksum that does not match its content address");
    }

    return createVerifyingStream(toReadable(response.Body as unknown as ArtifactBody), {
      sha256,
      size: metadata.size,
    });
  }

  async head(sha256: string): Promise<ArtifactMetadata | null> {
    const key = objectKeyForSha256(sha256);
    let response;

    try {
      response = await this.client.send(
        new HeadObjectCommand({
          Bucket: this.bucket,
          Key: key,
          ChecksumMode: "ENABLED",
        }),
      );
    } catch (error) {
      if (isNotFound(error)) return null;
      throw error;
    }

    const expectedChecksum = Buffer.from(sha256, "hex").toString("base64");
    if (
      !Number.isSafeInteger(response.ContentLength) ||
      response.ContentLength! < 0 ||
      response.Metadata?.sha256 !== sha256 ||
      response.Metadata?.size !== String(response.ContentLength) ||
      response.ChecksumSHA256 !== expectedChecksum
    ) {
      throw new ArtifactIntegrityError("S3 object metadata, checksum or byte length does not match its content address");
    }

    return {
      key,
      sha256,
      size: response.ContentLength!,
      ...(response.ContentType ? { contentType: response.ContentType } : {}),
    };
  }
}

function isNotFound(error: unknown): boolean {
  const details = errorDetails(error);
  return details.statusCode === 404 || details.name === "NotFound" || details.name === "NoSuchKey";
}

function isConditionalWriteConflict(error: unknown): boolean {
  const details = errorDetails(error);
  return (
    details.statusCode === 409 ||
    details.statusCode === 412 ||
    details.name === "PreconditionFailed" ||
    details.name === "ConditionalRequestConflict"
  );
}

function errorDetails(error: unknown): { name?: string; statusCode?: number } {
  if (typeof error !== "object" || error === null) return {};
  const value = error as {
    name?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };

  return {
    ...(typeof value.name === "string" ? { name: value.name } : {}),
    ...(typeof value.$metadata?.httpStatusCode === "number"
      ? { statusCode: value.$metadata.httpStatusCode }
      : {}),
  };
}
