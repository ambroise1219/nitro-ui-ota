import { describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import cbor from "cbor";
import {
  AppleAppAttestVerifier,
  AttestationVerificationError,
} from "../src/index.js";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/apple-app-attest-official.json", import.meta.url), "utf8"),
) as {
  keyId: string;
  expectedAppId: string;
  challenge: string;
  validAt: string;
  attestationObjectBase64: string;
};

function enrollmentVerifier(options: { environment?: "development" | "production"; requireExtensions?: boolean } = {}) {
  return new AppleAppAttestVerifier({
    environment: options.environment ?? "production",
    requireAuthenticatorExtensions: options.requireExtensions,
    clock: () => new Date(fixture.validAt),
  });
}

function verifyOfficialFixture(overrides: Partial<{
  keyId: string;
  attestationObject: Uint8Array;
  challenge: string;
  expectedAppId: string;
}> = {}) {
  return enrollmentVerifier().enroll({
    keyId: overrides.keyId ?? fixture.keyId,
    attestationObject: overrides.attestationObject ?? fixture.attestationObjectBase64,
    challenge: overrides.challenge ?? fixture.challenge,
    expectedAppId: overrides.expectedAppId ?? fixture.expectedAppId,
  });
}

function assertionFor(input: {
  privateKey: ReturnType<typeof generateKeyPairSync> ["privateKey"];
  appId: string;
  clientData: Buffer;
  counter: number;
  extensions?: boolean;
}): Buffer {
  const authenticatorData = Buffer.alloc(37);
  createHash("sha256").update(input.appId).digest().copy(authenticatorData, 0);
  authenticatorData[32] = input.extensions ? 0x80 : 0;
  authenticatorData.writeUInt32BE(input.counter, 33);

  const extensionData = input.extensions
    ? cbor.encode(new Map<unknown, unknown>([
      ["validationCategory", Buffer.from([4, 0, 0, 0])],
      ["bundleVersion", "42"],
    ]))
    : Buffer.alloc(0);
  const signedAuthenticatorData = Buffer.concat([authenticatorData, extensionData]);
  const clientDataHash = createHash("sha256").update(input.clientData).digest();
  const nonce = createHash("sha256").update(Buffer.concat([signedAuthenticatorData, clientDataHash])).digest();
  const signature = sign("sha256", nonce, input.privateKey);
  return cbor.encode(new Map([
    ["signature", signature],
    ["authenticatorData", signedAuthenticatorData],
  ]));
}

function keyIdFor(publicKey: ReturnType<typeof generateKeyPairSync> ["publicKey"]): string {
  const jwk = publicKey.export({ format: "jwk" });
  return createHash("sha256")
    .update(Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(jwk.x!, "base64url"),
      Buffer.from(jwk.y!, "base64url"),
    ]))
    .digest("base64");
}

describe("Apple App Attest enrollment", () => {
  test("verifies Apple's official attestation fixture and extracts the persisted public key", () => {
    const result = verifyOfficialFixture();
    expect(result.keyId).toBe(fixture.keyId);
    expect(result.counter).toBe(0);
    expect(result.environment).toBe("production");
    expect(result.validationCategory).toBe(1);
    expect(result.bundleVersion).toBe("1");
    expect(result.publicKeySpki).toContain("BEGIN PUBLIC KEY");
    expect(result.receipt?.length).toBeGreaterThan(1000);
  });

  test("fails closed for an expired certificate chain", () => {
    const verifier = new AppleAppAttestVerifier({ environment: "production" });
    expect(() => verifier.enroll({
      keyId: fixture.keyId,
      attestationObject: fixture.attestationObjectBase64,
      challenge: fixture.challenge,
      expectedAppId: fixture.expectedAppId,
    })).toThrow(AttestationVerificationError);
  });

  test("rejects altered challenge, App ID, keyId, environment and malformed CBOR", () => {
    expect(() => verifyOfficialFixture({ challenge: "another-server-challenge" })).toThrow(/nonce/i);
    expect(() => verifyOfficialFixture({ expectedAppId: "1234567890.com.attacker.app" })).toThrow(/RP ID/i);
    expect(() => verifyOfficialFixture({ keyId: Buffer.alloc(32, 7).toString("base64") })).toThrow(/credential/i);
    expect(() => enrollmentVerifier({ environment: "development" }).enroll({
      keyId: fixture.keyId,
      attestationObject: fixture.attestationObjectBase64,
      challenge: fixture.challenge,
      expectedAppId: fixture.expectedAppId,
    })).toThrow(/AAGUID/i);
    expect(() => enrollmentVerifier().enroll({
      keyId: fixture.keyId,
      attestationObject: Buffer.from([0xff]),
      challenge: fixture.challenge,
      expectedAppId: fixture.expectedAppId,
    })).toThrow(AttestationVerificationError);
  });

  test("rejects a modified leaf certificate even when the CBOR structure is intact", () => {
    const decoded = cbor.decodeFirstSync(Buffer.from(fixture.attestationObjectBase64, "base64")) as {
      fmt: string;
      attStmt: { x5c: Buffer[]; receipt: Buffer };
      authData: Buffer;
    };
    const leaf = Buffer.from(decoded.attStmt.x5c[0]!);
    leaf[leaf.length - 1] ^= 1;
    const altered = cbor.encode({
      ...decoded,
      attStmt: { ...decoded.attStmt, x5c: [leaf, decoded.attStmt.x5c[1]] },
    });

    expect(() => verifyOfficialFixture({ attestationObject: altered })).toThrow(AttestationVerificationError);
  });

  test("rejects a chain that substitutes the pinned root for Apple's intermediate", () => {
    const decoded = cbor.decodeFirstSync(Buffer.from(fixture.attestationObjectBase64, "base64")) as {
      fmt: string;
      attStmt: { x5c: Buffer[]; receipt: Buffer };
      authData: Buffer;
    };
    const rootPem = readFileSync(new URL("../certs/apple-app-attestation-root-ca.pem", import.meta.url));
    const rootDer = new X509Certificate(rootPem).raw;
    const altered = cbor.encode({
      ...decoded,
      attStmt: { ...decoded.attStmt, x5c: [decoded.attStmt.x5c[0], rootDer] },
    });

    expect(() => verifyOfficialFixture({ attestationObject: altered })).toThrow(AttestationVerificationError);
  });

  test("enforces optional authenticator-extension policy", () => {
    expect(() => enrollmentVerifier({ requireExtensions: true }).enroll({
      keyId: fixture.keyId,
      attestationObject: fixture.attestationObjectBase64,
      challenge: fixture.challenge,
      expectedAppId: fixture.expectedAppId,
    })).not.toThrow();

    expect(() => new AppleAppAttestVerifier({
      environment: "production",
      allowedValidationCategories: [4],
      clock: () => new Date(fixture.validAt),
    }).enroll({
      keyId: fixture.keyId,
      attestationObject: fixture.attestationObjectBase64,
      challenge: fixture.challenge,
      expectedAppId: fixture.expectedAppId,
    })).toThrow(/category/i);
  });
});

describe("Apple App Attest assertions", () => {
  test("verifies ECDSA signature, clientData challenge, RP ID, extensions and monotone counter", () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const keyId = keyIdFor(pair.publicKey);
    const challenge = "single-use-server-challenge-0001";
    const clientData = Buffer.from(JSON.stringify({ challenge, action: "update-check", releaseId: "rel_01" }));
    const assertion = assertionFor({
      privateKey: pair.privateKey,
      appId: fixture.expectedAppId,
      clientData,
      counter: 1,
      extensions: true,
    });
    const verifier = enrollmentVerifier();

    const result = verifier.verifyAssertion({
      keyId,
      assertion,
      clientData,
      challenge,
      publicKeySpki: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      expectedAppId: fixture.expectedAppId,
      expectedCounter: 0,
    });

    expect(result.counter).toBe(1);
    expect(result.validationCategory).toBe(4);
    expect(result.bundleVersion).toBe("42");
  });

  test("rejects altered request data, wrong challenge, wrong key, bad RP ID and replayed counters", () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const otherPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const keyId = keyIdFor(pair.publicKey);
    const challenge = "single-use-server-challenge-0002";
    const clientData = Buffer.from(JSON.stringify({ challenge, action: "release-download" }));
    const assertion = assertionFor({
      privateKey: pair.privateKey,
      appId: fixture.expectedAppId,
      clientData,
      counter: 2,
    });
    const publicKeySpki = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
    const verifier = enrollmentVerifier();
    const input = {
      keyId,
      assertion,
      clientData,
      challenge,
      publicKeySpki,
      expectedAppId: fixture.expectedAppId,
      expectedCounter: 1,
    };

    expect(() => verifier.verifyAssertion({ ...input, clientData: Buffer.from(clientData.toString().replace("release-download", "tampered")) })).toThrow(/signature/i);
    expect(() => verifier.verifyAssertion({ ...input, challenge: "different-server-challenge-0002" })).toThrow(/challenge/i);
    expect(() => verifier.verifyAssertion({ ...input, publicKeySpki: otherPair.publicKey.export({ type: "spki", format: "pem" }).toString() })).toThrow(/keyId/i);
    expect(() => verifier.verifyAssertion({ ...input, expectedAppId: "1234567890.com.other.app" })).toThrow(/RP ID/i);
    expect(() => verifier.verifyAssertion({ ...input, expectedCounter: 2 })).toThrow(/counter/i);
  });

  test("rejects assertions whose clientData does not embed the one-time challenge", () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const keyId = keyIdFor(pair.publicKey);
    const challenge = "single-use-server-challenge-0003";
    const clientData = Buffer.from(JSON.stringify({ challenge: "wrong", action: "update-check" }));
    const assertion = assertionFor({ privateKey: pair.privateKey, appId: fixture.expectedAppId, clientData, counter: 1 });

    expect(() => enrollmentVerifier().verifyAssertion({
      keyId,
      assertion,
      clientData,
      challenge,
      publicKeySpki: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      expectedAppId: fixture.expectedAppId,
      expectedCounter: 0,
    })).toThrow(/challenge/i);
  });

  test("rejects duplicate challenge keys in otherwise valid signed clientData", () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const keyId = keyIdFor(pair.publicKey);
    const challenge = "single-use-server-challenge-0004";
    const clientData = Buffer.from(`{"challenge":"${challenge}","challenge":"${challenge}"}`);
    const assertion = assertionFor({ privateKey: pair.privateKey, appId: fixture.expectedAppId, clientData, counter: 1 });

    expect(() => enrollmentVerifier().verifyAssertion({
      keyId,
      assertion,
      clientData,
      challenge,
      publicKeySpki: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      expectedAppId: fixture.expectedAppId,
      expectedCounter: 0,
    })).toThrow(/duplicate/i);
  });

  test("rejects an ECDSA signature modified after signing", () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const keyId = keyIdFor(pair.publicKey);
    const challenge = "single-use-server-challenge-0005";
    const clientData = Buffer.from(JSON.stringify({ challenge, action: "download" }));
    const decoded = cbor.decodeFirstSync(assertionFor({
      privateKey: pair.privateKey,
      appId: fixture.expectedAppId,
      clientData,
      counter: 1,
    })) as { signature: Buffer; authenticatorData: Buffer };
    const signature = Buffer.from(decoded.signature);
    signature[signature.length - 1] ^= 1;
    const assertion = cbor.encode({ ...decoded, signature });

    expect(() => enrollmentVerifier().verifyAssertion({
      keyId,
      assertion,
      clientData,
      challenge,
      publicKeySpki: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
      expectedAppId: fixture.expectedAppId,
      expectedCounter: 0,
    })).toThrow(/signature/i);
  });
});
