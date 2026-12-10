import { createHash, timingSafeEqual } from "node:crypto";
import { canonicalizeJson, type JsonValue } from "@ota/security";
import { AttestationVerificationError, reject } from "../errors.js";

export interface GoogleOAuthClient {
  getAccessToken(): Promise<string>;
}

export interface GooglePlayIntegrityDecodeRequest {
  readonly packageName: string;
  readonly integrityToken: string;
  readonly accessToken: string;
}

export interface GooglePlayIntegrityTransport {
  decodeIntegrityToken(request: GooglePlayIntegrityDecodeRequest): Promise<unknown>;
}

export interface GooglePlayIntegrityDecoder {
  decode(token: string, packageName: string): Promise<unknown>;
}

export interface GooglePlayIntegrityApiDecoderOptions {
  readonly oauthClient: GoogleOAuthClient;
  readonly transport?: GooglePlayIntegrityTransport;
}

export interface GooglePlayIntegrityVerifierOptions {
  readonly decoder: GooglePlayIntegrityDecoder;
  readonly maxTokenAgeMs?: number;
  readonly maxFutureSkewMs?: number;
}

export interface GooglePlayIntegrityVerifyInput {
  readonly token: string;
  readonly expectedPackageName: string;
  readonly expectedRequestHash: string;
  readonly expectedCertificateSha256: string;
  readonly now?: Date;
}

export interface GooglePlayIntegrityVerificationResult {
  readonly packageName: string;
  readonly requestHash: string;
  readonly timestampMillis: number;
  readonly appRecognitionVerdict: "PLAY_RECOGNIZED";
  readonly certificateSha256Digest: readonly string[];
}

const GOOGLE_DECODE_ENDPOINT = "https://playintegrity.googleapis.com/v1";
const DEFAULT_MAX_TOKEN_AGE_MS = 2 * 60 * 1000;
const DEFAULT_MAX_FUTURE_SKEW_MS = 30 * 1000;

function invalid(message: string): never {
  return reject("GOOGLE_INTEGRITY_INVALID", message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  try {
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
  } catch {
    return false;
  }
}

function ownValue(record: Record<string, unknown>, key: string, label: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (!descriptor || !("value" in descriptor)) invalid(`Google Play Integrity ${label} is missing or malformed`);
  return descriptor.value;
}

function getRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) invalid(`Google Play Integrity ${label} is malformed`);
  return value;
}

function getString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value.trim() !== value) {
    invalid(`Google Play Integrity ${label} is malformed`);
  }
  return value;
}

function decodeSha256Base64Url(value: string, label: string): Buffer {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) invalid(`Google Play Integrity ${label} must be a Base64URL SHA-256 digest`);
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== value) {
    invalid(`Google Play Integrity ${label} is malformed`);
  }
  return bytes;
}

function parseTimestampMillis(value: unknown): number {
  if (typeof value !== "string" || !/^[0-9]{1,16}$/.test(value)) {
    invalid("Google Play Integrity timestampMillis is malformed");
  }
  const timestamp = Number(value);
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0) {
    invalid("Google Play Integrity timestampMillis is outside the supported range");
  }
  return timestamp;
}

function validatePackageName(value: string): void {
  if (
    value.length > 255 ||
    !/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(value)
  ) {
    invalid("A valid Android application package name is required");
  }
}

function equalDigest(value: string, expected: Buffer): boolean {
  try {
    const actual = decodeSha256Base64Url(value, "digest");
    return actual.byteLength === expected.byteLength && timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/** Default HTTP transport for Google's standard decodeIntegrityToken endpoint. */
export class FetchGooglePlayIntegrityTransport implements GooglePlayIntegrityTransport {
  private readonly fetchImpl: typeof fetch;

  constructor(fetchImpl: typeof fetch = fetch) {
    this.fetchImpl = fetchImpl;
  }

  async decodeIntegrityToken(request: GooglePlayIntegrityDecodeRequest): Promise<unknown> {
    const url = `${GOOGLE_DECODE_ENDPOINT}/${encodeURIComponent(request.packageName)}:decodeIntegrityToken`;
    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method: "POST",
        redirect: "error",
        headers: {
          authorization: `Bearer ${request.accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ integrityToken: request.integrityToken }),
      });
    } catch (error) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google Play Integrity decode request failed", { cause: error });
    }

    if (!response.ok) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", `Google Play Integrity decode endpoint returned HTTP ${response.status}`);
    }

    let decoded: unknown;
    try {
      decoded = await response.json();
    } catch (error) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google Play Integrity decode endpoint returned malformed JSON", { cause: error });
    }

    if (!isRecord(decoded) || !Object.hasOwn(decoded, "tokenPayloadExternal")) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google Play Integrity decode endpoint omitted tokenPayloadExternal");
    }
    return decoded.tokenPayloadExternal;
  }
}

/** Compose an injected OAuth client with an injectable Google decode transport. */
export class GooglePlayIntegrityApiDecoder implements GooglePlayIntegrityDecoder {
  private readonly oauthClient: GoogleOAuthClient;
  private readonly transport: GooglePlayIntegrityTransport;

  constructor(options: GooglePlayIntegrityApiDecoderOptions) {
    if (!options.oauthClient || typeof options.oauthClient.getAccessToken !== "function") {
      throw new TypeError("An injectable Google OAuth client is required");
    }
    this.oauthClient = options.oauthClient;
    this.transport = options.transport ?? new FetchGooglePlayIntegrityTransport();
  }

  async decode(token: string, packageName: string): Promise<unknown> {
    if (typeof token !== "string" || token.length === 0 || token.length > 64 * 1024) {
      throw new AttestationVerificationError("GOOGLE_INTEGRITY_INVALID", "Google integrity token is malformed");
    }
    validatePackageName(packageName);

    let accessToken: string;
    try {
      accessToken = await this.oauthClient.getAccessToken();
    } catch (error) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google OAuth client could not obtain an access token", { cause: error });
    }
    if (typeof accessToken !== "string" || accessToken.length === 0 || accessToken.length > 16 * 1024) {
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google OAuth client returned no access token");
    }

    return this.transport.decodeIntegrityToken({
      packageName,
      integrityToken: token,
      accessToken,
    });
  }
}

/** Hash the one-time nonce and canonical request payload into Google's requestHash. */
export function createPlayIntegrityRequestHash(challenge: string | Uint8Array, requestPayload: JsonValue): string {
  const challengeBytes = typeof challenge === "string" ? Buffer.from(challenge, "utf8") : Buffer.from(challenge);
  if (challengeBytes.length < 16 || challengeBytes.length > 4096) {
    throw new TypeError("Play Integrity challenge must contain between 16 and 4096 bytes");
  }
  return createHash("sha256")
    .update(challengeBytes)
    .update(Buffer.from([0]))
    .update(canonicalizeJson(requestPayload))
    .digest("base64url");
}

export class GooglePlayIntegrityVerifier {
  private readonly decoder: GooglePlayIntegrityDecoder;
  private readonly maxTokenAgeMs: number;
  private readonly maxFutureSkewMs: number;

  constructor(options: GooglePlayIntegrityVerifierOptions) {
    if (!options.decoder || typeof options.decoder.decode !== "function") {
      throw new TypeError("An injectable Google Play Integrity decoder is required");
    }
    this.maxTokenAgeMs = options.maxTokenAgeMs ?? DEFAULT_MAX_TOKEN_AGE_MS;
    this.maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
    if (
      !Number.isSafeInteger(this.maxTokenAgeMs) ||
      this.maxTokenAgeMs <= 0 ||
      !Number.isSafeInteger(this.maxFutureSkewMs) ||
      this.maxFutureSkewMs < 0
    ) {
      throw new TypeError("Google Play Integrity freshness windows must be safe non-negative millisecond values");
    }
    this.decoder = options.decoder;
  }

  async verify(input: GooglePlayIntegrityVerifyInput): Promise<GooglePlayIntegrityVerificationResult> {
    validatePackageName(input.expectedPackageName);
    if (typeof input.token !== "string" || input.token.length === 0 || input.token.length > 64 * 1024) {
      invalid("Google integrity token is malformed");
    }
    const expectedHashBytes = decodeSha256Base64Url(input.expectedRequestHash, "expectedRequestHash");
    const expectedCertificateBytes = decodeSha256Base64Url(
      input.expectedCertificateSha256,
      "expectedCertificateSha256",
    );

    let decoded: unknown;
    try {
      decoded = await this.decoder.decode(input.token, input.expectedPackageName);
    } catch (error) {
      if (error instanceof AttestationVerificationError) throw error;
      throw new AttestationVerificationError("GOOGLE_DECODER_UNAVAILABLE", "Google Play Integrity token could not be decoded by Google", { cause: error });
    }

    const payload = getRecord(decoded, "decoded payload");
    const requestDetails = getRecord(ownValue(payload, "requestDetails", "requestDetails"), "requestDetails");
    const appIntegrity = getRecord(ownValue(payload, "appIntegrity", "appIntegrity"), "appIntegrity");

    const requestPackageName = getString(ownValue(requestDetails, "requestPackageName", "requestPackageName"), "requestPackageName");
    const requestHash = getString(ownValue(requestDetails, "requestHash", "requestHash"), "requestHash");
    if (requestPackageName !== input.expectedPackageName) invalid("Google requestPackageName does not match the expected package");
    if (!equalDigest(requestHash, expectedHashBytes)) invalid("Google requestHash does not match the protected request");

    const timestampMillis = parseTimestampMillis(ownValue(requestDetails, "timestampMillis", "timestampMillis"));
    const now = input.now ?? new Date();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) invalid("Verification clock is invalid");
    const age = now.getTime() - timestampMillis;
    if (age > this.maxTokenAgeMs || age < -this.maxFutureSkewMs) {
      invalid("Google Play Integrity token timestamp is outside the allowed freshness window");
    }

    const appRecognitionVerdict = getString(ownValue(appIntegrity, "appRecognitionVerdict", "appRecognitionVerdict"), "appRecognitionVerdict");
    if (appRecognitionVerdict !== "PLAY_RECOGNIZED") invalid("Google did not recognize this application as Play distributed");

    const packageName = getString(ownValue(appIntegrity, "packageName", "appIntegrity.packageName"), "appIntegrity.packageName");
    if (packageName !== input.expectedPackageName) invalid("Google appIntegrity packageName does not match the expected package");

    const certificateDigests = ownValue(appIntegrity, "certificateSha256Digest", "certificateSha256Digest");
    if (!Array.isArray(certificateDigests) || certificateDigests.length === 0 || certificateDigests.length > 8) {
      invalid("Google certificateSha256Digest is missing or malformed");
    }
    const normalizedDigests = certificateDigests.map((value) => {
      const digest = getString(value, "certificateSha256Digest entry");
      decodeSha256Base64Url(digest, "certificateSha256Digest entry");
      return digest;
    });
    if (!normalizedDigests.some((digest) => equalDigest(digest, expectedCertificateBytes))) {
      invalid("Google signing-certificate digest does not match the configured certificate");
    }

    return {
      packageName,
      requestHash,
      timestampMillis,
      appRecognitionVerdict,
      certificateSha256Digest: normalizedDigests,
    };
  }
}
