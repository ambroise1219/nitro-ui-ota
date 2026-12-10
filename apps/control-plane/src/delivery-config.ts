import { createPrivateKey } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { S3Client } from "@aws-sdk/client-s3";
import { FileSystemArtifactStore, S3ArtifactStore, type ArtifactStore } from "@ota/storage";
import { Ed25519ReleaseSigner, type UpdateDeliveryDependencies } from "./signing.js";
import { VerifiedArtifactStorage } from "./storage-adapter.js";
import { SignedArtifactDownloads } from "./artifact-downloads.js";
import { parseRuntimeTrust, SignedNitroRuntimeVerifier } from "./runtime-verifier.js";

async function readConfiguredFile(path: string, maximumBytes: number, secret: boolean): Promise<Buffer> {
  if (!isAbsolute(path)) throw new Error("Configured file paths must be absolute.");
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size > maximumBytes || stat.size === 0 ||
      (secret && (stat.mode & 0o077) !== 0)) {
      throw new Error(secret
        ? "Secret files must be bounded regular files readable only by their owner."
        : "Configured files must be bounded regular files.");
    }
    const buffer = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await file.stat();
    if (offset !== stat.size || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) {
      buffer.fill(0);
      throw new Error("Configured file changed while reading.");
    }
    return buffer.subarray(0, offset);
  } finally {
    await file.close();
  }
}
const readPrivateFile = (path: string) => readConfiguredFile(path, 16_384, true);

function requireSetting(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`Missing delivery setting: ${name}`);
  return value;
}

/** Secrets are supplied by the operator; missing integrations remain fail-closed. */
export async function createDeliveryDependencies(env: NodeJS.ProcessEnv): Promise<UpdateDeliveryDependencies> {
  const result: UpdateDeliveryDependencies = {};
  if (env.OTA_RUNTIME_TRUST_FILE) {
    const raw = await readConfiguredFile(env.OTA_RUNTIME_TRUST_FILE, 1_048_576, false);
    result.runtimeDescriptorVerifier = new SignedNitroRuntimeVerifier(parseRuntimeTrust(JSON.parse(raw.toString("utf8"))));
  }
  if (env.OTA_RELEASE_SIGNING_KEY_FILE || env.OTA_RELEASE_SIGNING_KEY_ID) {
    const keyId = requireSetting(env, "OTA_RELEASE_SIGNING_KEY_ID");
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(keyId)) throw new Error("Invalid release signing key ID.");
    const material = await readPrivateFile(requireSetting(env, "OTA_RELEASE_SIGNING_KEY_FILE"));
    let privateKey;
    try {
      privateKey = createPrivateKey(material);
    } finally {
      material.fill(0);
    }
    if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("Release signing requires an Ed25519 key.");
    result.signer = new Ed25519ReleaseSigner({
      getActiveKeyId: async () => keyId,
      getPrivateKey: async (requested) => requested === keyId ? privateKey : null,
    });
  }
  let store: ArtifactStore | undefined;
  switch (env.OTA_ARTIFACT_STORE) {
    case undefined: break;
    case "filesystem":
      store = new FileSystemArtifactStore({ rootDirectory: requireSetting(env, "OTA_ARTIFACT_DIRECTORY") });
      break;
    case "s3": {
      const endpoint = env.S3_ENDPOINT;
      if (endpoint) {
        const url = new URL(endpoint);
        if (url.username || url.password || url.search || url.hash || !(url.protocol === "https:" ||
          (env.NODE_ENV !== "production" && url.protocol === "http:" &&
          ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)))) {
          throw new Error("S3 endpoint must use HTTPS, except local development.");
        }
      }
      const credentials = env.S3_ACCESS_KEY_ID || env.S3_SECRET_ACCESS_KEY ? {
        accessKeyId: requireSetting(env, "S3_ACCESS_KEY_ID"),
        secretAccessKey: requireSetting(env, "S3_SECRET_ACCESS_KEY"),
        ...(env.S3_SESSION_TOKEN ? { sessionToken: env.S3_SESSION_TOKEN } : {}),
      } : undefined;
      const client = new S3Client({
        region: requireSetting(env, "S3_REGION"),
        ...(endpoint ? { endpoint } : {}),
        ...(credentials ? { credentials } : {}),
        forcePathStyle: env.S3_FORCE_PATH_STYLE === "true",
      });
      store = new S3ArtifactStore({ client, bucket: requireSetting(env, "S3_BUCKET") });
      break;
    }
    default: throw new Error("Unsupported OTA artifact storage backend.");
  }
  if (store) {
    const keyMaterial = await readPrivateFile(requireSetting(env, "OTA_DOWNLOAD_HMAC_KEY_FILE"));
    const keyText = keyMaterial.toString("ascii").trim();
    keyMaterial.fill(0);
    const key = Buffer.from(keyText, "base64url");
    try {
      if (key.length !== 32 || key.toString("base64url") !== keyText) throw new Error("Invalid artifact capability key.");
      const downloads = new SignedArtifactDownloads(store, requireSetting(env, "OTA_PUBLIC_ORIGIN"), key, env.NODE_ENV !== "production");
      result.artifactStore = store;
      result.artifactDownloads = downloads;
      result.artifactStorage = new VerifiedArtifactStorage(store, downloads);
    } finally {
      key.fill(0);
    }
  } else if (env.OTA_DOWNLOAD_HMAC_KEY_FILE || env.OTA_PUBLIC_ORIGIN) {
    throw new Error("Artifact delivery configuration requires a storage backend.");
  }
  return result;
}
