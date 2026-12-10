import type { Readable } from "node:stream";

export interface ArtifactMetadata {
  readonly key: string;
  readonly sha256: string;
  readonly size: number;
  readonly contentType?: string;
}

export type ArtifactBody = Uint8Array | Readable | AsyncIterable<Uint8Array>;

export interface PutArtifactInput {
  readonly body: ArtifactBody;
  readonly sha256: string;
  readonly size: number;
  readonly contentType?: string;
}

/** Implementations must create immutable objects addressed by their SHA-256 digest. */
export interface ArtifactStore {
  put(input: PutArtifactInput): Promise<ArtifactMetadata>;
  get(sha256: string): Promise<Readable>;
  head(sha256: string): Promise<ArtifactMetadata | null>;
}

export class ArtifactStoreError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ArtifactStoreError";
  }
}

export class ArtifactNotFoundError extends ArtifactStoreError {
  constructor(sha256: string) {
    super(`Artifact ${sha256} was not found`);
    this.name = "ArtifactNotFoundError";
  }
}

export class ArtifactConflictError extends ArtifactStoreError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ArtifactConflictError";
  }
}

export class ArtifactIntegrityError extends ArtifactStoreError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ArtifactIntegrityError";
  }
}
