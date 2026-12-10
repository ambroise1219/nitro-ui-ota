import {
  createHash,
  createPublicKey,
  verify as verifySignature,
  X509Certificate,
  type KeyObject,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import cbor from "cbor";
import { assertAppId, challengeBytes, decodeBase64KeyId, equalBytes, toBytes, type BinaryInput } from "../binary.js";
import { AttestationVerificationError, reject } from "../errors.js";
import { bitStringHasBit, certificateExtensions, sequenceOctetString } from "./der.js";

const APP_ATTEST_NONCE_OID = "1.2.840.113635.100.8.2";
const APP_ATTEST_EKU_OID = "1.2.840.113635.100.4.24";
const BASIC_CONSTRAINTS_OID = "2.5.29.19";
const KEY_USAGE_OID = "2.5.29.15";
const APPLE_ROOT_SHA256 = "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932";
const MAX_ATTESTATION_BYTES = 128 * 1024;
const MAX_ASSERTION_BYTES = 64 * 1024;
const MAX_CERTIFICATE_BYTES = 64 * 1024;
const APPLE_ROOT_PEM = readFileSync(
  fileURLToPath(new URL("../../certs/apple-app-attestation-root-ca.pem", import.meta.url)),
  "utf8",
);

const APP_ATTEST_ROOT = new X509Certificate(APPLE_ROOT_PEM);
if (APP_ATTEST_ROOT.fingerprint256.replaceAll(":", "").toLowerCase() !== APPLE_ROOT_SHA256) {
  throw new Error("Bundled Apple App Attestation root certificate fingerprint does not match its pin");
}

export type AppleAppAttestEnvironment = "development" | "production";

export interface AppleAppAttestVerifierOptions {
  readonly environment: AppleAppAttestEnvironment;
  readonly allowedValidationCategories?: readonly number[];
  readonly allowedBundleVersions?: readonly string[];
  readonly requireAuthenticatorExtensions?: boolean;
  readonly clock?: () => Date;
}

export interface AppleEnrollmentInput {
  readonly keyId: string;
  readonly attestationObject: BinaryInput;
  /** Exact bytes supplied as `clientDataHash` to attestKey (raw challenge or its SHA-256, as used by the client). */
  readonly challenge: string | Uint8Array;
  readonly expectedAppId: string;
}

export interface AppleEnrollmentResult {
  readonly keyId: string;
  /** PEM-encoded SubjectPublicKeyInfo; persist this with keyId and counter. */
  readonly publicKeySpki: string;
  readonly counter: 0;
  /** Opaque Apple fraud receipt. It is not verified by this package. */
  readonly receipt?: Buffer;
  readonly validationCategory?: number;
  readonly bundleVersion?: string;
  readonly environment: AppleAppAttestEnvironment;
}

export interface AppleAssertionInput {
  readonly keyId: string;
  readonly assertion: BinaryInput;
  /** Exact request clientData bytes signed by generateAssertion. */
  readonly clientData: Uint8Array;
  /** One-time server challenge that must be embedded in clientData.challenge. */
  readonly challenge: string;
  /** Public key returned by enrollment and loaded from server-side persistence. */
  readonly publicKeySpki: string;
  readonly expectedAppId: string;
  /** Last counter persisted by the Control Plane for this key. */
  readonly expectedCounter: number;
}

export interface AppleAssertionResult {
  readonly counter: number;
  readonly validationCategory?: number;
  readonly bundleVersion?: string;
}

type CborMap = Map<unknown, unknown>;

function fail(message: string): never {
  return reject("APPLE_ATTESTATION_INVALID", message);
}

function failAssertion(message: string): never {
  return reject("APPLE_ASSERTION_INVALID", message);
}

function decodeCborMap(bytes: Buffer, code: "APPLE_ATTESTATION_INVALID" | "APPLE_ASSERTION_INVALID"): CborMap {
  try {
    const value = cbor.decodeFirstSync(bytes, {
      max_depth: 16,
      preferMap: true,
      preventDuplicateKeys: true,
    });
    if (!(value instanceof Map)) {
      throw new Error("Expected a CBOR map");
    }
    return value;
  } catch {
    throw new AttestationVerificationError(code, "Apple App Attest object contains malformed CBOR");
  }
}

function requiredMapValue(map: CborMap, key: string | number, code: "APPLE_ATTESTATION_INVALID" | "APPLE_ASSERTION_INVALID"): unknown {
  if (!map.has(key)) {
    throw new AttestationVerificationError(code, "Apple App Attest object is missing a required field");
  }
  return map.get(key);
}

function getBuffer(value: unknown, code: "APPLE_ATTESTATION_INVALID" | "APPLE_ASSERTION_INVALID"): Buffer {
  if (!(value instanceof Uint8Array)) {
    throw new AttestationVerificationError(code, "Apple App Attest binary field is malformed");
  }
  return Buffer.from(value);
}

function sha256(value: Uint8Array): Buffer {
  return createHash("sha256").update(value).digest();
}

function validateCertificateTime(certificate: X509Certificate, now: Date, code: "APPLE_ATTESTATION_INVALID"): void {
  if (
    !Number.isFinite(now.getTime()) ||
    now < certificate.validFromDate ||
    now > certificate.validToDate
  ) {
    throw new AttestationVerificationError(code, "Apple App Attest certificate is outside its validity period");
  }
}

function validateCertificateExtensions(
  certificate: X509Certificate,
  isCa: boolean,
  code: "APPLE_ATTESTATION_INVALID",
): void {
  const extensions = certificateExtensions(certificate.raw, code);
  const allowedCritical = new Set([BASIC_CONSTRAINTS_OID, KEY_USAGE_OID]);

  for (const extension of extensions.values()) {
    if (extension.critical && !allowedCritical.has(extension.oid)) {
      throw new AttestationVerificationError(code, "Apple certificate contains an unsupported critical extension");
    }
  }

  const basicConstraints = extensions.get(BASIC_CONSTRAINTS_OID);
  const keyUsage = extensions.get(KEY_USAGE_OID);
  if (!basicConstraints?.critical || !keyUsage?.critical || certificate.ca !== isCa) {
    throw new AttestationVerificationError(code, "Apple certificate has invalid CA or key-usage constraints");
  }

  if (isCa && !bitStringHasBit(keyUsage.value, 5, code)) {
    throw new AttestationVerificationError(code, "Apple CA certificate is missing keyCertSign usage");
  }
  if (!isCa && !bitStringHasBit(keyUsage.value, 0, code)) {
    throw new AttestationVerificationError(code, "Apple credential certificate is missing digitalSignature usage");
  }
}

function validateAppleCertificateChain(x5c: unknown, now: Date): X509Certificate {
  if (!Array.isArray(x5c) || x5c.length !== 2) {
    fail("Apple App Attest must provide one credential certificate and one intermediate certificate");
  }

  const certificates = x5c.map((value) => {
    const der = getBuffer(value, "APPLE_ATTESTATION_INVALID");
    if (der.length > MAX_CERTIFICATE_BYTES) fail("Apple App Attest certificate is too large");
    try {
      return new X509Certificate(der);
    } catch {
      fail("Apple App Attest certificate is malformed");
    }
  });

  const root = APP_ATTEST_ROOT;
  validateCertificateTime(root, now, "APPLE_ATTESTATION_INVALID");
  validateCertificateExtensions(root, true, "APPLE_ATTESTATION_INVALID");
  if (!root.checkIssued(root) || !root.verify(root.publicKey)) {
    fail("Pinned Apple App Attestation root certificate is invalid");
  }

  for (let index = 0; index < certificates.length; index += 1) {
    const certificate = certificates[index]!;
    const isLeaf = index === 0;
    validateCertificateTime(certificate, now, "APPLE_ATTESTATION_INVALID");
    validateCertificateExtensions(certificate, !isLeaf, "APPLE_ATTESTATION_INVALID");

    const issuer = certificates[index + 1] ?? root;
    if (!certificate.checkIssued(issuer) || !certificate.verify(issuer.publicKey)) {
      fail("Apple App Attest certificate chain signature or issuer is invalid");
    }
  }

  const leaf = certificates[0]!;
  if (!leaf.keyUsage?.includes(APP_ATTEST_EKU_OID)) {
    fail("Apple credential certificate is not valid for App Attest");
  }

  return leaf;
}

function publicKeyPoint(key: KeyObject, code: "APPLE_ATTESTATION_INVALID" | "APPLE_ASSERTION_INVALID"): Buffer {
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new AttestationVerificationError(code, "Apple App Attest key must use ECDSA P-256");
  }
  const jwk = key.export({ format: "jwk" });
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new AttestationVerificationError(code, "Apple App Attest public key is malformed");
  }
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  if (x.length !== 32 || y.length !== 32) {
    throw new AttestationVerificationError(code, "Apple App Attest public key coordinates are malformed");
  }
  return Buffer.concat([Buffer.from([0x04]), x, y]);
}

function decodeCosePublicKey(encoded: Buffer): { readonly publicKey: KeyObject; readonly point: Buffer; readonly length: number } {
  try {
    const decoded = cbor.decodeFirstSync(encoded, {
      extendedResults: true,
      max_depth: 8,
      preferMap: true,
      preventDuplicateKeys: true,
    }) as { value: unknown; length: number; unused?: Buffer };
    if (!(decoded.value instanceof Map) || decoded.value.size !== 5) {
      throw new Error("Invalid COSE key map");
    }

    const cose = decoded.value as Map<number, unknown>;
    const kty = cose.get(1);
    const algorithm = cose.get(3);
    const curve = cose.get(-1);
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (kty !== 2 || algorithm !== -7 || curve !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
      throw new Error("Unsupported COSE public key");
    }
    const xBytes = Buffer.from(x);
    const yBytes = Buffer.from(y);
    if (xBytes.length !== 32 || yBytes.length !== 32 || decoded.length <= 0) {
      throw new Error("Invalid COSE EC2 coordinates");
    }

    const publicKey = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: xBytes.toString("base64url"),
        y: yBytes.toString("base64url"),
      },
      format: "jwk",
    });

    return {
      publicKey,
      point: Buffer.concat([Buffer.from([0x04]), xBytes, yBytes]),
      length: decoded.length,
    };
  } catch {
    fail("Apple authenticator data contains an invalid COSE public key");
  }
}

function validateExtensions(
  encoded: Buffer | undefined,
  options: AppleAppAttestVerifierOptions,
  code: "APPLE_ATTESTATION_INVALID" | "APPLE_ASSERTION_INVALID",
): { validationCategory?: number; bundleVersion?: string } {
  if (!encoded) {
    if (options.requireAuthenticatorExtensions) {
      throw new AttestationVerificationError(code, "Apple authenticator extensions are required by policy");
    }
    return {};
  }

  let extensions: CborMap;
  try {
    extensions = decodeCborMap(encoded, code);
  } catch (error) {
    throw error;
  }

  const categoryValue = extensions.get("apple_validation_category_01") ?? extensions.get("validationCategory");
  let validationCategory: number | undefined;
  if (categoryValue instanceof Uint8Array && categoryValue.byteLength === 4) {
    validationCategory = Buffer.from(categoryValue).readUInt32LE(0);
  } else if (typeof categoryValue === "number" && Number.isSafeInteger(categoryValue)) {
    validationCategory = categoryValue;
  } else if (categoryValue !== undefined) {
    throw new AttestationVerificationError(code, "Apple validation-category extension is malformed");
  }

  const bundleValue = extensions.get("apple_bundle_version_01") ?? extensions.get("bundleVersion");
  const bundleVersion = typeof bundleValue === "string" && bundleValue.length > 0
    ? bundleValue
    : undefined;
  if (bundleValue !== undefined && !bundleVersion) {
    throw new AttestationVerificationError(code, "Apple bundle-version extension is malformed");
  }

  if (options.requireAuthenticatorExtensions && (validationCategory === undefined || bundleVersion === undefined)) {
    throw new AttestationVerificationError(code, "Apple validation-category and bundle-version extensions are required");
  }

  if (validationCategory !== undefined) {
    if (![1, 2, 3, 4, 5, 6, 10].includes(validationCategory)) {
      throw new AttestationVerificationError(code, "Apple validation category is invalid");
    }
    if (
      options.allowedValidationCategories &&
      !options.allowedValidationCategories.includes(validationCategory)
    ) {
      throw new AttestationVerificationError(code, "Apple validation category is not allowed by policy");
    }
  }

  if (
    bundleVersion !== undefined &&
    options.allowedBundleVersions &&
    !options.allowedBundleVersions.includes(bundleVersion)
  ) {
    throw new AttestationVerificationError(code, "Apple bundle version is not allowed by policy");
  }

  return {
    ...(validationCategory !== undefined ? { validationCategory } : {}),
    ...(bundleVersion !== undefined ? { bundleVersion } : {}),
  };
}

function validateClientData(clientData: Buffer, challenge: string): void {
  const raw = new TextDecoder("utf-8", { fatal: true }).decode(clientData);
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    failAssertion("Apple assertion clientData must be valid UTF-8 JSON");
  }
  assertNoDuplicateJsonKeys(raw);

  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !Object.hasOwn(value, "challenge") ||
    (value as Record<string, unknown>).challenge !== challenge
  ) {
    failAssertion("Apple assertion clientData does not contain the expected one-time challenge");
  }
}

function assertNoDuplicateJsonKeys(json: string): void {
  const skipWhitespace = (start: number): number => {
    let index = start;
    while (index < json.length && /\s/.test(json[index]!)) index += 1;
    return index;
  };

  const scanString = (start: number): { end: number; value: string } => {
    let index = start + 1;
    while (index < json.length) {
      if (json[index] === "\\") {
        index += 2;
      } else if (json[index] === '"') {
        const end = index + 1;
        return { end, value: JSON.parse(json.slice(start, end)) as string };
      } else {
        index += 1;
      }
    }
    failAssertion("Apple assertion clientData contains malformed JSON");
  };

  const scanValue = (start: number): number => {
    let index = skipWhitespace(start);
    const first = json[index];

    if (first === '"') return scanString(index).end;
    if (first === "[") {
      index = skipWhitespace(index + 1);
      if (json[index] === "]") return index + 1;
      while (index < json.length) {
        index = scanValue(index);
        index = skipWhitespace(index);
        if (json[index] === "]") return index + 1;
        index = skipWhitespace(index + 1);
      }
      failAssertion("Apple assertion clientData contains malformed JSON");
    }
    if (first === "{") {
      const keys = new Set<string>();
      index = skipWhitespace(index + 1);
      if (json[index] === "}") return index + 1;
      while (index < json.length) {
        if (json[index] !== '"') failAssertion("Apple assertion clientData contains malformed JSON");
        const key = scanString(index);
        if (keys.has(key.value)) failAssertion("Apple assertion clientData contains duplicate JSON object keys");
        keys.add(key.value);
        index = skipWhitespace(key.end);
        if (json[index] !== ":") failAssertion("Apple assertion clientData contains malformed JSON");
        index = scanValue(index + 1);
        index = skipWhitespace(index);
        if (json[index] === "}") return index + 1;
        if (json[index] !== ",") failAssertion("Apple assertion clientData contains malformed JSON");
        index = skipWhitespace(index + 1);
      }
      failAssertion("Apple assertion clientData contains malformed JSON");
    }

    while (index < json.length && !/[\s,\]}]/.test(json[index]!)) index += 1;
    return index;
  };

  const end = skipWhitespace(scanValue(0));
  if (end !== json.length) failAssertion("Apple assertion clientData contains malformed JSON");
}

export class AppleAppAttestVerifier {
  private readonly options: AppleAppAttestVerifierOptions;

  constructor(options: AppleAppAttestVerifierOptions) {
    if (options.environment !== "development" && options.environment !== "production") {
      throw new TypeError("Apple App Attest environment must be development or production");
    }
    if (
      options.allowedValidationCategories?.some((value) => !Number.isInteger(value) || ![1, 2, 3, 4, 5, 6, 10].includes(value)) ||
      options.allowedBundleVersions?.some((value) => typeof value !== "string" || value.length === 0)
    ) {
      throw new TypeError("Apple App Attest allowlists contain invalid values");
    }
    this.options = options;
  }

  enroll(input: AppleEnrollmentInput): AppleEnrollmentResult {
    try {
      assertAppId(input.expectedAppId, "APPLE_ATTESTATION_INVALID");
      const keyIdBytes = decodeBase64KeyId(input.keyId, "APPLE_ATTESTATION_INVALID");
      const challenge = challengeBytes(input.challenge, "APPLE_ATTESTATION_INVALID");
      const attestationBytes = toBytes(
        input.attestationObject,
        "Apple attestation object",
        "APPLE_ATTESTATION_INVALID",
        MAX_ATTESTATION_BYTES,
      );

      const attestation = decodeCborMap(attestationBytes, "APPLE_ATTESTATION_INVALID");
      if (attestation.size !== 3 || requiredMapValue(attestation, "fmt", "APPLE_ATTESTATION_INVALID") !== "apple-appattest") {
        fail("Apple attestation object has an unexpected format");
      }

      const attStmt = requiredMapValue(attestation, "attStmt", "APPLE_ATTESTATION_INVALID");
      if (!(attStmt instanceof Map)) fail("Apple attestation statement is malformed");
      const authData = getBuffer(requiredMapValue(attestation, "authData", "APPLE_ATTESTATION_INVALID"), "APPLE_ATTESTATION_INVALID");
      const x5c = requiredMapValue(attStmt as CborMap, "x5c", "APPLE_ATTESTATION_INVALID");
      const receiptValue = requiredMapValue(attStmt as CborMap, "receipt", "APPLE_ATTESTATION_INVALID");
      if ((attStmt as CborMap).size !== 2 || !(receiptValue instanceof Uint8Array)) {
        fail("Apple attestation statement fields are malformed");
      }

      const now = (this.options.clock ?? (() => new Date()))();
      const leaf = validateAppleCertificateChain(x5c, now);
      const leafExtensions = certificateExtensions(leaf.raw, "APPLE_ATTESTATION_INVALID");
      const nonceExtension = leafExtensions.get(APP_ATTEST_NONCE_OID);
      if (!nonceExtension) fail("Apple credential certificate is missing its App Attest nonce extension");

      if (authData.length < 55 || (authData[32]! & 0x40) === 0) {
        fail("Apple attestation authenticator data is truncated or missing attested credential data");
      }
      const counter = authData.readUInt32BE(33);
      if (counter !== 0) fail("Apple attestation counter must start at zero");

      const expectedAaguid = this.options.environment === "production"
        ? Buffer.concat([Buffer.from("appattest", "ascii"), Buffer.alloc(7)])
        : Buffer.from("appattestdevelop", "ascii");
      if (!equalBytes(authData.subarray(37, 53), expectedAaguid)) {
        fail("Apple attestation AAGUID does not match the configured environment");
      }

      const credentialIdLength = authData.readUInt16BE(53);
      if (credentialIdLength !== 32 || authData.length <= 55 + credentialIdLength) {
        fail("Apple attestation credential identifier is malformed");
      }
      const credentialId = authData.subarray(55, 55 + credentialIdLength);
      if (!equalBytes(credentialId, keyIdBytes)) fail("Apple attestation credential identifier does not match keyId");

      const cose = decodeCosePublicKey(authData.subarray(55 + credentialIdLength));
      const extensionsBytes = authData.subarray(55 + credentialIdLength + cose.length);
      const extensionResult = validateExtensions(
        extensionsBytes.length > 0 ? extensionsBytes : undefined,
        this.options,
        "APPLE_ATTESTATION_INVALID",
      );

      const certificatePoint = publicKeyPoint(leaf.publicKey, "APPLE_ATTESTATION_INVALID");
      if (!equalBytes(certificatePoint, cose.point)) {
        fail("Apple attested COSE key does not match the credential certificate public key");
      }
      if (!equalBytes(sha256(certificatePoint), keyIdBytes)) {
        fail("Apple keyId does not match the SHA-256 hash of the credential public key");
      }

      const appIdHash = sha256(Buffer.from(input.expectedAppId, "utf8"));
      if (!equalBytes(authData.subarray(0, 32), appIdHash)) {
        fail("Apple authenticator RP ID hash does not match the expected App ID");
      }

      const expectedNonce = sha256(Buffer.concat([authData, challenge]));
      const certificateNonce = sequenceOctetString(nonceExtension.value, "APPLE_ATTESTATION_INVALID");
      if (!equalBytes(certificateNonce, expectedNonce)) {
        fail("Apple credential certificate nonce does not match the one-time challenge");
      }

      const publicKeySpki = leaf.publicKey.export({ type: "spki", format: "pem" }).toString();
      return {
        keyId: input.keyId,
        publicKeySpki,
        counter: 0,
        ...(receiptValue instanceof Uint8Array ? { receipt: Buffer.from(receiptValue) } : {}),
        ...extensionResult,
        environment: this.options.environment,
      };
    } catch (error) {
      if (error instanceof AttestationVerificationError) throw error;
      throw new AttestationVerificationError(
        "APPLE_ATTESTATION_INVALID",
        "Apple App Attest enrollment proof could not be verified",
        { cause: error },
      );
    }
  }

  verifyAssertion(input: AppleAssertionInput): AppleAssertionResult {
    try {
      assertAppId(input.expectedAppId, "APPLE_ASSERTION_INVALID");
      const keyIdBytes = decodeBase64KeyId(input.keyId, "APPLE_ASSERTION_INVALID");
      const challenge = challengeBytes(input.challenge, "APPLE_ASSERTION_INVALID");
      const clientData = Buffer.from(input.clientData);
      if (clientData.length === 0 || clientData.length > 1024 * 1024) {
        failAssertion("Apple assertion clientData has an invalid byte length");
      }
      const assertionBytes = toBytes(input.assertion, "Apple assertion", "APPLE_ASSERTION_INVALID", MAX_ASSERTION_BYTES);

      if (!Number.isSafeInteger(input.expectedCounter) || input.expectedCounter < 0) {
        failAssertion("Stored Apple assertion counter is invalid");
      }
      validateClientData(clientData, input.challenge);

      const assertion = decodeCborMap(assertionBytes, "APPLE_ASSERTION_INVALID");
      if (assertion.size !== 2) failAssertion("Apple assertion contains unexpected fields");
      const signature = getBuffer(requiredMapValue(assertion, "signature", "APPLE_ASSERTION_INVALID"), "APPLE_ASSERTION_INVALID");
      const authData = getBuffer(requiredMapValue(assertion, "authenticatorData", "APPLE_ASSERTION_INVALID"), "APPLE_ASSERTION_INVALID");
      if (signature.length < 8 || signature.length > 80 || authData.length < 37 || authData.length > 4096) {
        failAssertion("Apple assertion signature or authenticator data has an invalid length");
      }

      const flags = authData[32]!;
      if ((flags & 0x40) !== 0) failAssertion("Apple assertion must not contain attested credential data");
      const hasExtensions = (flags & 0x80) !== 0;
      const extensionBytes = authData.subarray(37);
      if (hasExtensions && extensionBytes.length === 0) {
        failAssertion("Apple assertion extension flag does not match authenticator data");
      }

      const extensionResult = validateExtensions(
        extensionBytes.length > 0 ? extensionBytes : undefined,
        this.options,
        "APPLE_ASSERTION_INVALID",
      );

      if (
        typeof input.publicKeySpki !== "string" ||
        !input.publicKeySpki.startsWith("-----BEGIN PUBLIC KEY-----") ||
        input.publicKeySpki.includes("PRIVATE KEY") ||
        input.publicKeySpki.includes("CERTIFICATE")
      ) {
        failAssertion("Stored Apple key must be a PEM SubjectPublicKeyInfo public key");
      }
      const publicKey = createPublicKey(input.publicKeySpki);
      const point = publicKeyPoint(publicKey, "APPLE_ASSERTION_INVALID");
      if (!equalBytes(sha256(point), keyIdBytes)) {
        failAssertion("Stored Apple public key does not match the supplied keyId");
      }

      const appIdHash = sha256(Buffer.from(input.expectedAppId, "utf8"));
      if (!equalBytes(authData.subarray(0, 32), appIdHash)) {
        failAssertion("Apple assertion RP ID hash does not match the expected App ID");
      }

      const counter = authData.readUInt32BE(33);
      if (counter <= input.expectedCounter || counter === 0) {
        failAssertion("Apple assertion counter is not strictly increasing");
      }

      const clientDataHash = sha256(clientData);
      const nonce = sha256(Buffer.concat([authData, clientDataHash]));
      if (!verifySignature("sha256", nonce, publicKey, signature)) {
        failAssertion("Apple assertion signature is invalid");
      }

      return { counter, ...extensionResult };
    } catch (error) {
      if (error instanceof AttestationVerificationError) throw error;
      throw new AttestationVerificationError(
        "APPLE_ASSERTION_INVALID",
        "Apple App Attest assertion could not be verified",
        { cause: error },
      );
    }
  }
}

export const APPLE_APP_ATTEST_ROOT_SHA256 = APPLE_ROOT_SHA256;
