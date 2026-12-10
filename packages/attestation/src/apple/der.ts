import { AttestationVerificationError, type AttestationErrorCode } from "../errors.js";

interface DerElement {
  readonly tag: number;
  readonly contentStart: number;
  readonly end: number;
}

export interface CertificateExtension {
  readonly oid: string;
  readonly critical: boolean;
  readonly value: Buffer;
}

function invalid(code: AttestationErrorCode): never {
  throw new AttestationVerificationError(code, "Apple certificate contains malformed DER data");
}

function readElement(
  bytes: Buffer,
  offset: number,
  limit: number,
  code: AttestationErrorCode,
): DerElement {
  if (offset >= limit || limit > bytes.length) invalid(code);
  const tag = bytes[offset]!;
  if ((tag & 0x1f) === 0x1f) invalid(code);

  const firstLength = bytes[offset + 1];
  if (firstLength === undefined) invalid(code);

  let contentStart = offset + 2;
  let length = firstLength;

  if (firstLength === 0x80) invalid(code);
  if ((firstLength & 0x80) !== 0) {
    const lengthBytes = firstLength & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4 || contentStart + lengthBytes > limit) invalid(code);
    if (bytes[contentStart] === 0) invalid(code);

    length = 0;
    for (let index = 0; index < lengthBytes; index += 1) {
      length = length * 256 + bytes[contentStart + index]!;
    }
    if (length < 128) invalid(code);
    contentStart += lengthBytes;
  }

  const end = contentStart + length;
  if (!Number.isSafeInteger(end) || end > limit) invalid(code);
  return { tag, contentStart, end };
}

function children(
  bytes: Buffer,
  parent: DerElement,
  code: AttestationErrorCode,
): DerElement[] {
  const result: DerElement[] = [];
  let offset = parent.contentStart;
  while (offset < parent.end) {
    const child = readElement(bytes, offset, parent.end, code);
    result.push(child);
    offset = child.end;
  }
  if (offset !== parent.end) invalid(code);
  return result;
}

function decodeOid(bytes: Buffer, element: DerElement, code: AttestationErrorCode): string {
  if (element.tag !== 0x06 || element.contentStart === element.end) invalid(code);
  const arcs: number[] = [];
  let value = 0;
  let open = false;

  for (let index = element.contentStart; index < element.end; index += 1) {
    const byte = bytes[index]!;
    if (!open && byte === 0x80) invalid(code);
    value = value * 128 + (byte & 0x7f);
    if (!Number.isSafeInteger(value)) invalid(code);
    open = (byte & 0x80) !== 0;
    if (!open) {
      arcs.push(value);
      value = 0;
    }
  }

  if (open || arcs.length === 0) invalid(code);
  const first = arcs.shift()!;
  const firstArc = Math.min(2, Math.floor(first / 40));
  const secondArc = first - firstArc * 40;
  return [firstArc, secondArc, ...arcs].join(".");
}

export function certificateExtensions(
  certificateDer: Buffer,
  code: AttestationErrorCode,
): ReadonlyMap<string, CertificateExtension> {
  const certificate = readElement(certificateDer, 0, certificateDer.length, code);
  if (certificate.tag !== 0x30 || certificate.end !== certificateDer.length) invalid(code);
  const certificateParts = children(certificateDer, certificate, code);
  const tbs = certificateParts[0];
  if (!tbs || tbs.tag !== 0x30) invalid(code);

  const tbsParts = children(certificateDer, tbs, code);
  const extensionContainer = tbsParts.find((part) => part.tag === 0xa3);
  if (!extensionContainer) invalid(code);

  const explicitParts = children(certificateDer, extensionContainer, code);
  if (explicitParts.length !== 1 || explicitParts[0]!.tag !== 0x30) invalid(code);

  const extensionList = children(certificateDer, explicitParts[0]!, code);
  const extensions = new Map<string, CertificateExtension>();

  for (const extensionSequence of extensionList) {
    if (extensionSequence.tag !== 0x30) invalid(code);
    const parts = children(certificateDer, extensionSequence, code);
    if (parts.length < 2 || parts.length > 3) invalid(code);
    const oid = decodeOid(certificateDer, parts[0]!, code);
    let valueIndex = 1;
    let critical = false;

    if (parts[valueIndex]!.tag === 0x01) {
      const boolean = parts[valueIndex]!;
      if (boolean.end - boolean.contentStart !== 1) invalid(code);
      const value = certificateDer[boolean.contentStart]!;
      if (value !== 0x00 && value !== 0xff) invalid(code);
      critical = value === 0xff;
      valueIndex += 1;
    }

    const extensionValue = parts[valueIndex];
    if (!extensionValue || extensionValue.tag !== 0x04 || valueIndex !== parts.length - 1) {
      invalid(code);
    }
    if (extensions.has(oid)) invalid(code);

    extensions.set(oid, {
      oid,
      critical,
      value: certificateDer.subarray(extensionValue.contentStart, extensionValue.end),
    });
  }

  return extensions;
}

export function sequenceOctetString(
  encoded: Buffer,
  code: AttestationErrorCode,
): Buffer {
  const sequence = readElement(encoded, 0, encoded.length, code);
  if (sequence.tag !== 0x30 || sequence.end !== encoded.length) invalid(code);
  const values = children(encoded, sequence, code);
  if (values.length !== 1) invalid(code);
  let octet = values[0]!;
  if (octet.tag === 0xa1) {
    const explicitValues = children(encoded, octet, code);
    if (explicitValues.length !== 1 || explicitValues[0]!.tag !== 0x04) invalid(code);
    octet = explicitValues[0]!;
  }
  if (octet.tag !== 0x04) invalid(code);
  return Buffer.from(encoded.subarray(octet.contentStart, octet.end));
}

export function bitStringHasBit(
  encoded: Buffer,
  bitIndex: number,
  code: AttestationErrorCode,
): boolean {
  const bitString = readElement(encoded, 0, encoded.length, code);
  if (bitString.tag !== 0x03 || bitString.end !== encoded.length || bitString.contentStart === bitString.end) {
    invalid(code);
  }
  const unusedBits = encoded[bitString.contentStart]!;
  const data = encoded.subarray(bitString.contentStart + 1, bitString.end);
  if (unusedBits > 7 || data.length === 0 || (data[data.length - 1]! & ((1 << unusedBits) - 1)) !== 0) {
    invalid(code);
  }
  const byteIndex = Math.floor(bitIndex / 8);
  if (byteIndex >= data.length) return false;
  return (data[byteIndex]! & (0x80 >> (bitIndex % 8))) !== 0;
}
