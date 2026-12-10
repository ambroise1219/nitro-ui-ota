import type { ArtifactStore } from "@ota/storage";
import type { ArtifactStorage } from "./signing.js";

export interface PresignedDownloadUrlProvider {
  createDownloadUrl(storageKey: string, expiresInSeconds: number): Promise<{ url: string; expiresAt: string }>;
}

/** Checks the immutable content-addressed object before asking the configured URL provider to sign it. */
export class VerifiedArtifactStorage implements ArtifactStorage {
  constructor(
    private readonly store: ArtifactStore,
    private readonly downloadUrls: PresignedDownloadUrlProvider,
  ) {}

  async createDownloadUrl(
    artifact: { storageKey: string; sha256: string; size: number },
    expiresInSeconds: number,
  ): Promise<{ url: string; expiresAt: string }> {
    if (
      !/^[a-f0-9]{64}$/.test(artifact.sha256) ||
      artifact.storageKey !== `sha256/${artifact.sha256.slice(0, 2)}/${artifact.sha256}` ||
      !Number.isSafeInteger(artifact.size) ||
      artifact.size < 0
    ) {
      throw new TypeError("Artifact metadata is not a valid content-addressed object");
    }

    const stored = await this.store.head(artifact.sha256);
    if (!stored || stored.key !== artifact.storageKey || stored.sha256 !== artifact.sha256 || stored.size !== artifact.size) {
      throw new Error("The immutable artifact is missing or its stored metadata does not match the release manifest");
    }

    return this.downloadUrls.createDownloadUrl(stored.key, expiresInSeconds);
  }
}
