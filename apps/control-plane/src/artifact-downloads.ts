import { createHmac, timingSafeEqual } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { ArtifactStore } from "@ota/storage";
import type { PresignedDownloadUrlProvider } from "./storage-adapter.js";

const digestPattern = /^[a-f0-9]{64}$/;
const signaturePattern = /^[A-Za-z0-9_-]{43}$/;
const route = "/api/v1/client/artifacts/";
const maximumLifetime = 300;
function isLoopback(host: string): boolean {
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

/** Short-lived bearer capability for precisely one immutable digest. Never log URL query strings. */
export class SignedArtifactDownloads implements PresignedDownloadUrlProvider {
  private readonly origin: string;
  private readonly key: Buffer;

  constructor(
    readonly store: ArtifactStore,
    baseUrl: string,
    key: Uint8Array,
    allowLoopbackHttp = false,
    private readonly now: () => number = Date.now,
  ) {
    const parsed = new URL(baseUrl);
    if (parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash ||
      !(parsed.protocol === "https:" || (allowLoopbackHttp && parsed.protocol === "http:" && isLoopback(parsed.hostname)))) {
      throw new Error("Artifact download origin must be HTTPS (HTTP loopback is development-only).");
    }
    if (key.byteLength !== 32) throw new Error("Artifact capability key must be 32 bytes.");
    this.key = Buffer.from(key);
    this.origin = parsed.origin;
  }

  private sign(digest: string, expires: number): Buffer {
    return createHmac("sha256", this.key).update(`ota-artifact-v1\n${digest}\n${expires}`).digest();
  }

  async createDownloadUrl(storageKey: string, expiresInSeconds: number): Promise<{ url: string; expiresAt: string }> {
    const digest = storageKey.split("/").at(-1) ?? "";
    if (!digestPattern.test(digest) || storageKey !== `sha256/${digest.slice(0, 2)}/${digest}` ||
      !Number.isInteger(expiresInSeconds) || expiresInSeconds < 1 || expiresInSeconds > maximumLifetime) {
      throw new Error("Invalid artifact capability request.");
    }
    const expires = Math.floor(this.now() / 1000) + expiresInSeconds;
    const url = new URL(route + digest, this.origin);
    url.searchParams.set("expires", String(expires));
    url.searchParams.set("signature", this.sign(digest, expires).toString("base64url"));
    return { url: url.toString(), expiresAt: new Date(expires * 1000).toISOString() };
  }

  authorizes(digest: string, expiresText: unknown, signature: unknown): boolean {
    if (!digestPattern.test(digest) || typeof expiresText !== "string" || !/^[1-9][0-9]{0,14}$/.test(expiresText) ||
      typeof signature !== "string" || !signaturePattern.test(signature)) return false;
    const expires = Number(expiresText);
    const now = Math.floor(this.now() / 1000);
    if (!Number.isSafeInteger(expires) || expires <= now || expires > now + maximumLifetime) return false;
    const bytes = Buffer.from(signature, "base64url");
    return bytes.length === 32 && bytes.toString("base64url") === signature &&
      timingSafeEqual(bytes, this.sign(digest, expires));
  }
}

export function registerArtifactDownloadRoute(app: FastifyInstance, downloads?: SignedArtifactDownloads): void {
  app.get(route + ":sha256", {
    logLevel: "silent",
    schema: { tags: ["client"], summary: "Fetch an immutable artifact using a short-lived signed capability" },
  }, async (request, reply) => {
    const { sha256 } = request.params as { sha256: string };
    const query = request.query as Record<string, unknown>;
    reply.header("Cache-Control", "private, no-store").header("Referrer-Policy", "no-referrer");
    if (!downloads || !query || Object.keys(query).length !== 2 || !downloads.authorizes(sha256, query.expires, query.signature)) {
      return reply.code(404).send({ error: { code: "ARTIFACT_UNKNOWN", message: "Artifact is unavailable." } });
    }
    try {
      const metadata = await downloads.store.head(sha256);
      if (!metadata || metadata.sha256 !== sha256 || !Number.isSafeInteger(metadata.size) || metadata.size < 1) {
        return reply.code(404).send({ error: { code: "ARTIFACT_UNKNOWN", message: "Artifact is unavailable." } });
      }
      const stream = await downloads.store.get(sha256);
      return reply.type("application/octet-stream").header("Content-Length", String(metadata.size)).send(stream);
    } catch {
      return reply.code(503).send({ error: { code: "SERVICE_UNAVAILABLE", message: "Artifact is unavailable." } });
    }
  });
}
