import { timingSafeEqual } from "node:crypto";
import { AttestationVerificationError, type AttestationErrorCode } from "./errors.js";

export type BinaryInput = Uint8Array | string;

export function toBytes(
  value: BinaryInput,
  label: string,
  code: AttestationErrorCode,
  maxBytes: number,
): Buffer {
  let bytes: Buffer;

  if (typeof value === "string") {
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
      throw new AttestationVerificationError(code, `${label} must be standard Base64`);
    }
    bytes = Buffer.from(value, "base64");
    if (bytes.toString("base64") !== value) {
      throw new AttestationVerificationError(code, `${label} must be canonical Base64`);
    }
  } else if (value instanceof Uint8Array) {
    bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  } else {
    throw new AttestationVerificationError(code, `${label} must be bytes or Base64`);
  }

  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    throw new AttestationVerificationError(code, `${label} has an invalid byte length`);
  }

  return Buffer.from(bytes);
}

export function challengeBytes(
  value: string | Uint8Array,
  code: AttestationErrorCode,
): Buffer {
  const bytes = typeof value === "string" ? Buffer.from(value, "utf8") : Buffer.from(value);
  if (bytes.byteLength < 16 || bytes.byteLength > 4096) {
    throw new AttestationVerificationError(code, "Challenge must contain between 16 and 4096 bytes");
  }
  return bytes;
}

export function decodeBase64KeyId(value: string, code: AttestationErrorCode): Buffer {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) {
    throw new AttestationVerificationError(code, "Apple keyId must be a 32-byte Base64 SHA-256 digest");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.byteLength !== 32 || decoded.toString("base64") !== value) {
    throw new AttestationVerificationError(code, "Apple keyId is malformed");
  }
  return decoded;
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
}

export function assertAppId(value: string, code: AttestationErrorCode): void {
  if (
    typeof value !== "string" ||
    value.length < 3 ||
    value.length > 255 ||
    value.trim() !== value ||
    !value.includes(".") ||
    /[\u0000-\u0020\u007f]/.test(value)
  ) {
    throw new AttestationVerificationError(code, "A valid Apple App ID (prefix.bundleIdentifier) is required");
  }
}
