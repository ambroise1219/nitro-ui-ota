import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  AttestationVerificationError,
  createPlayIntegrityRequestHash,
  FetchGooglePlayIntegrityTransport,
  GooglePlayIntegrityApiDecoder,
  GooglePlayIntegrityVerifier,
  type GooglePlayIntegrityDecoder,
} from "../src/index.js";

const packageName = "com.example.otaapp";
const challenge = "single-use-server-challenge-android-0001";
const payload = { action: "update-check", releaseId: "rel_01", platform: "android" };
const requestHash = createPlayIntegrityRequestHash(challenge, payload);
const certificateDigest = createHash("sha256").update("example Play signing certificate").digest("base64url");
const now = new Date("2026-12-10T17:00:00.000Z");

function claims(overrides: {
  requestPackageName?: string;
  requestHash?: string;
  timestampMillis?: string;
  appRecognitionVerdict?: string;
  packageName?: string;
  certificateSha256Digest?: string[];
} = {}) {
  return {
    requestDetails: {
      requestPackageName: overrides.requestPackageName ?? packageName,
      requestHash: overrides.requestHash ?? requestHash,
      timestampMillis: overrides.timestampMillis ?? String(now.getTime() - 5_000),
    },
    appIntegrity: {
      appRecognitionVerdict: overrides.appRecognitionVerdict ?? "PLAY_RECOGNIZED",
      packageName: overrides.packageName ?? packageName,
      certificateSha256Digest: overrides.certificateSha256Digest ?? [certificateDigest],
    },
  };
}

class FakeDecoder implements GooglePlayIntegrityDecoder {
  calls: Array<{ token: string; packageName: string }> = [];
  result: unknown;

  constructor(result: unknown) {
    this.result = result;
  }

  async decode(token: string, requestedPackageName: string): Promise<unknown> {
    this.calls.push({ token, packageName: requestedPackageName });
    return this.result;
  }
}

function verifier(result: unknown = claims(), options: { maxTokenAgeMs?: number; maxFutureSkewMs?: number } = {}) {
  const decoder = new FakeDecoder(result);
  return {
    decoder,
    verifier: new GooglePlayIntegrityVerifier({ decoder, ...options }),
  };
}

const validInput = {
  token: "opaque-google-integrity-token",
  expectedPackageName: packageName,
  expectedRequestHash: requestHash,
  expectedCertificateSha256: certificateDigest,
  now,
};

describe("Google Play Integrity standard verification", () => {
  test("accepts only a Google-decoded, fresh, request-bound Play-recognized verdict", async () => {
    const { decoder, verifier: instance } = verifier();
    const result = await instance.verify(validInput);

    expect(result.packageName).toBe(packageName);
    expect(result.requestHash).toBe(requestHash);
    expect(result.appRecognitionVerdict).toBe("PLAY_RECOGNIZED");
    expect(result.certificateSha256Digest).toEqual([certificateDigest]);
    expect(decoder.calls).toEqual([{ token: validInput.token, packageName }]);
  });

  test("binds the request hash to both the one-time challenge and canonical payload", () => {
    expect(createPlayIntegrityRequestHash(challenge, payload)).toBe(requestHash);
    expect(createPlayIntegrityRequestHash(`${challenge}-other`, payload)).not.toBe(requestHash);
    expect(createPlayIntegrityRequestHash(challenge, { ...payload, releaseId: "rel_02" })).not.toBe(requestHash);
  });

  test("rejects package, request hash, verdict and signing-certificate mismatches", async () => {
    const badPayloads = [
      claims({ requestPackageName: "com.attacker.app" }),
      claims({ packageName: "com.attacker.app" }),
      claims({ requestHash: createHash("sha256").update("other request").digest("base64url") }),
      claims({ appRecognitionVerdict: "UNRECOGNIZED_VERSION" }),
      claims({ certificateSha256Digest: [createHash("sha256").update("other certificate").digest("base64url")] }),
      { requestDetails: {}, appIntegrity: {} },
    ];

    for (const decoded of badPayloads) {
      const { verifier: instance } = verifier(decoded);
      await expect(instance.verify(validInput)).rejects.toBeInstanceOf(AttestationVerificationError);
    }
  });

  test("rejects stale and future-dated verdict timestamps", async () => {
    const stale = verifier(claims({ timestampMillis: String(now.getTime() - 121_000) })).verifier;
    const future = verifier(claims({ timestampMillis: String(now.getTime() + 31_000) })).verifier;

    await expect(stale.verify(validInput)).rejects.toThrow(/freshness/i);
    await expect(future.verify(validInput)).rejects.toThrow(/freshness/i);
  });

  test("rejects malformed digest encodings and invalid timestamp formats", async () => {
    const malformedHash = verifier();
    await expect(malformedHash.verifier.verify({ ...validInput, expectedRequestHash: "not-a-digest" })).rejects.toThrow();

    const malformedTimestamp = verifier(claims({ timestampMillis: "2026-12-10T17:00:00Z" }));
    await expect(malformedTimestamp.verifier.verify(validInput)).rejects.toThrow(/timestamp/i);

    const malformedCertificate = verifier(claims({ certificateSha256Digest: ["short"] }));
    await expect(malformedCertificate.verifier.verify(validInput)).rejects.toThrow(/digest/i);
  });
});

describe("Google OAuth decode adapter", () => {
  test("injects OAuth and transport clients and unwraps tokenPayloadExternal without network", async () => {
    const decodedClaims = claims();
    const calls: unknown[] = [];
    const decoder = new GooglePlayIntegrityApiDecoder({
      oauthClient: {
        async getAccessToken() {
          return "test-only-access-token";
        },
      },
      transport: {
        async decodeIntegrityToken(request) {
          calls.push(request);
          return decodedClaims;
        },
      },
    });

    await expect(decoder.decode("opaque-token", packageName)).resolves.toBe(decodedClaims);
    expect(calls).toEqual([{
      packageName,
      integrityToken: "opaque-token",
      accessToken: "test-only-access-token",
    }]);
  });

  test("builds the standard Google endpoint request through an injected fetch function", async () => {
    let capturedUrl = "";
    let capturedInit: RequestInit | undefined;
    const transport = new FetchGooglePlayIntegrityTransport(async (input, init) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response(JSON.stringify({ tokenPayloadExternal: claims() }), { status: 200 });
    });
    const decoder = new GooglePlayIntegrityApiDecoder({
      oauthClient: { async getAccessToken() { return "mock-oauth-token"; } },
      transport,
    });

    const decoded = await decoder.decode("opaque-token", packageName);
    expect(decoded).toEqual(claims());
    expect(capturedUrl).toBe(`https://playintegrity.googleapis.com/v1/${packageName}:decodeIntegrityToken`);
    expect(capturedInit?.method).toBe("POST");
    expect(new Headers(capturedInit?.headers).get("authorization")).toBe("Bearer mock-oauth-token");
    expect(JSON.parse(String(capturedInit?.body))).toEqual({ integrityToken: "opaque-token" });
  });

  test("fails closed when OAuth or Google's decode endpoint fails", async () => {
    const oauthFailure = new GooglePlayIntegrityApiDecoder({
      oauthClient: { async getAccessToken() { throw new Error("credential unavailable"); } },
      transport: { async decodeIntegrityToken() { throw new Error("must not run"); } },
    });
    await expect(oauthFailure.decode("opaque-token", packageName)).rejects.toBeInstanceOf(AttestationVerificationError);

    const endpointFailure = new GooglePlayIntegrityApiDecoder({
      oauthClient: { async getAccessToken() { return "token"; } },
      transport: { async decodeIntegrityToken() { throw new Error("network unavailable"); } },
    });
    await expect(endpointFailure.decode("opaque-token", packageName)).rejects.toThrow(/network unavailable/);
  });
});
