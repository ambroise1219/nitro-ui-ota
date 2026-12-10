# @ota/security

Security primitives shared by the OTA Control Plane, CLI and clients.

Run `bun run build` to generate the Node.js ESM package in `dist/`. Bun workspace consumers resolve the TypeScript source directly; Node consumers use the compiled output.

## Signing contract

`canonicalizeJson(value)` serializes plain JSON values using RFC 8785 (JCS). It rejects values that cannot safely be represented as JSON, including non-finite numbers, sparse arrays, accessors, custom prototypes, circular references, symbols, `undefined` and unpaired UTF-16 surrogates.

`signPayload(payload, keyId, privateKey)` signs the canonical UTF-8 bytes with Ed25519 and returns a detached envelope:

```ts
{
  algorithm: "Ed25519",
  keyId: "release-key-2026-01",
  signature: "<base64url-without-padding>"
}
```

Private keys are supplied by the caller as an unencrypted PKCS8 PEM string or a private Ed25519 `KeyObject`. The package does not generate, persist, serialize or log private keys. Key custody, rotation and revocation belong to the caller's key-management boundary.

`importPublicKey()` accepts only SPKI PEM or a public Ed25519 `KeyObject`; it rejects private keys. `verifyPayload()` accepts a `ReadonlyMap` of key IDs to public keys and returns `false` for unknown keys, malformed envelopes, invalid signatures, mismatched payloads, mismatched payload/envelope `keyId` values and malformed canonicalizable input. If a payload has its own `keyId` field, it must match the detached envelope's `keyId`.

## Artifact integrity

- `hashBytes()` hashes an in-memory byte array.
- `hashStream()` hashes an async byte stream without buffering the full artifact and can enforce a maximum byte length.
- `hashFile()` hashes a file through a stream.
- `verifyArtifact()` checks both SHA-256 and exact byte length against manifest values.

Hashes are lowercase hexadecimal SHA-256 strings. Byte lengths must be non-negative safe integers.

## Limitations

- Node.js 22 or newer is required.
- The caller owns private-key storage, key rotation, revocation, root-key ceremonies and signing authorization.
- The package does not define the ReleaseManifest or DeploymentEnvelope schema; those belong to `@ota/protocol`.
- RFC 8785 serialization is provided by the small Apache-2.0 `canonicalize` dependency, with stricter input validation at this package boundary.
