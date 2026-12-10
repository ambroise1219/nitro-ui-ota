export type AttestationErrorCode =
  | "APPLE_ATTESTATION_INVALID"
  | "APPLE_ASSERTION_INVALID"
  | "GOOGLE_INTEGRITY_INVALID"
  | "GOOGLE_DECODER_UNAVAILABLE";

export class AttestationVerificationError extends Error {
  readonly code: AttestationErrorCode;

  constructor(code: AttestationErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "AttestationVerificationError";
    this.code = code;
  }
}

export function reject(
  code: AttestationErrorCode,
  message: string,
): never {
  throw new AttestationVerificationError(code, message);
}
