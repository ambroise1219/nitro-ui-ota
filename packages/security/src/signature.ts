import {
  createPrivateKey,
  createPublicKey,
  KeyObject,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { canonicalizeJson } from "./canonical-json.js";

export const SIGNATURE_ALGORITHM = "Ed25519" as const;

export interface DetachedSignatureEnvelope {
  readonly algorithm: typeof SIGNATURE_ALGORITHM;
  readonly keyId: string;
  readonly signature: string;
}

export type PrivateSigningKey = string | KeyObject;
export type PublicVerificationKey = string | KeyObject;
export type PublicKeySet = ReadonlyMap<string, PublicVerificationKey>;

const KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{86}$/;

function assertKeyId(keyId: string): void {
  if (!KEY_ID_PATTERN.test(keyId)) {
    throw new TypeError("keyId must be 1-128 URL-safe identifier characters");
  }
}

function toPrivateEd25519Key(input: PrivateSigningKey): KeyObject {
  let key: KeyObject;

  if (typeof input === "string") {
    if (!input.startsWith("-----BEGIN PRIVATE KEY-----")) {
      throw new TypeError("Private signing keys must be unencrypted PKCS8 PEM");
    }
    key = createPrivateKey(input);
  } else if (input instanceof KeyObject) {
    key = input;
  } else {
    throw new TypeError("A PKCS8 PEM string or private KeyObject is required");
  }

  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Private signing key must be an Ed25519 private key");
  }

  return key;
}

function toPublicEd25519Key(input: PublicVerificationKey): KeyObject {
  let key: KeyObject;

  if (typeof input === "string") {
    if (!input.startsWith("-----BEGIN PUBLIC KEY-----")) {
      throw new TypeError("Public verification keys must be SPKI PEM");
    }
    key = createPublicKey(input);
  } else if (input instanceof KeyObject) {
    key = input;
  } else {
    throw new TypeError("An SPKI PEM string or public KeyObject is required");
  }

  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Verification key must be an Ed25519 public key");
  }

  return key;
}

/** Import a public Ed25519 verification key; private keys are rejected. */
export function importPublicKey(input: PublicVerificationKey): KeyObject {
  return toPublicEd25519Key(input);
}

function assertPayloadKeyIdMatches(payload: unknown, keyId: string): void {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) return;
  const descriptor = Object.getOwnPropertyDescriptor(payload, "keyId");
  if (descriptor && (!("value" in descriptor) || descriptor.value !== keyId)) {
    throw new TypeError("Payload keyId must match the detached signature keyId");
  }
}

function isDetachedEnvelope(value: unknown): value is DetachedSignatureEnvelope {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;

  const keys = Reflect.ownKeys(value);
  if (
    keys.length !== 3 ||
    !keys.every((key) => typeof key === "string") ||
    !keys.includes("algorithm") ||
    !keys.includes("keyId") ||
    !keys.includes("signature")
  ) {
    return false;
  }

  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (keys.some((key) => typeof key !== "string" || !descriptors[key]?.enumerable || !("value" in descriptors[key]!))) {
    return false;
  }

  const envelope = Object.fromEntries(
    keys.map((key) => [key as string, descriptors[key as string]!.value]),
  ) as Record<string, unknown>;
  return (
    envelope.algorithm === SIGNATURE_ALGORITHM &&
    typeof envelope.keyId === "string" &&
    KEY_ID_PATTERN.test(envelope.keyId) &&
    typeof envelope.signature === "string" &&
    SIGNATURE_PATTERN.test(envelope.signature)
  );
}

/** Sign canonical JSON bytes with a caller-owned Ed25519 private key. */
export function signPayload(
  payload: unknown,
  keyId: string,
  privateKey: PrivateSigningKey,
): DetachedSignatureEnvelope {
  assertKeyId(keyId);
  assertPayloadKeyIdMatches(payload, keyId);
  const key = toPrivateEd25519Key(privateKey);
  const signature = cryptoSign(null, canonicalizeJson(payload), key).toString("base64url");

  return Object.freeze({
    algorithm: SIGNATURE_ALGORITHM,
    keyId,
    signature,
  });
}

/** Verify a detached signature. All malformed or untrusted inputs fail closed as `false`. */
export function verifyPayload(
  payload: unknown,
  envelope: unknown,
  publicKeys: PublicKeySet,
): boolean {
  try {
    if (!isDetachedEnvelope(envelope)) return false;
    assertPayloadKeyIdMatches(payload, envelope.keyId);

    const publicKey = publicKeys.get(envelope.keyId);
    if (!publicKey) return false;

    const key = toPublicEd25519Key(publicKey);
    const signature = Buffer.from(envelope.signature, "base64url");
    if (signature.length !== 64 || signature.toString("base64url") !== envelope.signature) {
      return false;
    }

    return cryptoVerify(null, canonicalizeJson(payload), key, signature);
  } catch {
    return false;
  }
}
