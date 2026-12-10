# @ota/attestation

Server-side verification of native app-attestation proofs for the generic OTA platform. This package has no embedded credentials, private keys, service-account secrets or production configuration.

## Apple App Attest

`AppleAppAttestVerifier` implements the two-phase App Attest flow:

1. `enroll()` decodes the Apple CBOR attestation object, validates the credential and intermediate X.509 certificates up to the bundled Apple App Attestation Root CA, checks the certificate validity windows and critical extensions, verifies CA/key-usage constraints and the App Attest EKU, and checks the credential certificate's nonce extension (`1.2.840.113635.100.8.2`). It validates the App ID/RP ID hash, production or development AAGUID, zero initial counter, COSE P-256 key, credential ID and key ID. The returned `publicKeySpki` is the public key the Control Plane must persist with `keyId` and counter `0`.
2. `verifyAssertion()` receives the stored SPKI key, exact request `clientData` bytes, the expected one-time challenge and the last persisted counter. It verifies that `clientData.challenge` matches the expected challenge, rejects duplicate JSON object keys, checks the RP ID hash and key ID, validates the ECDSA signature and requires a strictly increasing counter. It returns the new counter only after every check succeeds.

The `challenge` supplied to `enroll()` is the exact byte sequence the client supplied as `clientDataHash` to Apple's `attestKey` call. Apple's own validation-guide fixture uses the raw 24-byte `example_server_challenge`; the separate *Establishing your app's integrity* example hashes a challenge before passing it to `attestKey`. Pass the exact bytes used by the native client: if that client passes `SHA256(serverChallenge)`, pass those 32 digest bytes to `enroll()`.

The assertion `clientData` must be the exact UTF-8 JSON bytes sent by the client to `generateAssertion`, including a top-level string `challenge` property. Include the protected request fields in those bytes so the signature binds the challenge and the request. Do not parse and reserialize the request before passing it to the verifier.

### Apple trust anchor

`certs/apple-app-attestation-root-ca.pem` is the Apple App Attestation Root CA downloaded from Apple's [Apple Private PKI repository](https://www.apple.com/certificateauthority/private/) ([official PEM](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem)), which Apple links from its [Attestation Object Validation Guide](https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide). Its SHA-256 fingerprint is pinned in code as:

`1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`

The current App Attest chain is expected to contain the credential leaf and one intermediate; the pinned root is supplied by the package and is not accepted from the client. Certificate signatures, issuer relationships, validity periods, CA constraints, key usages, leaf EKU and unknown critical extensions are checked. The package does not perform OCSP/CRL revocation checks or Apple receipt/fraud-metric verification. The receipt returned by `enroll()` is opaque and unverified; do not treat it as a separate trust signal without implementing Apple's receipt validation flow.

The optional `allowedValidationCategories`, `allowedBundleVersions` and `requireAuthenticatorExtensions` options let the application impose its own launch policy. When extension values are present they are type-checked and validated; category values use Apple's little-endian four-byte representation or a CBOR unsigned integer. Older iOS versions may omit these optional extension values. Apple currently appends the attestation extension map even when the ED flag remains clear in its published iOS 27 sample, so the verifier parses a trailing map independently of that flag while rejecting an ED flag with no extension data.

The Control Plane owns challenge issuance/one-time consumption and persistence. It must update the stored assertion counter with an atomic compare-and-swap in the same transaction as the protected action; two concurrent requests verified against the same old counter must not both commit.

## Google Play Integrity Standard API

`GooglePlayIntegrityVerifier` never decrypts or trusts a client-supplied JWT. It accepts a `GooglePlayIntegrityDecoder` port and validates the payload returned by Google's standard `decodeIntegrityToken` API:

- `requestDetails.requestPackageName` equals the configured package;
- `requestDetails.requestHash` equals the server-computed request hash;
- `requestDetails.timestampMillis` is within the configured freshness window (default: two minutes old, at most 30 seconds in the future);
- `appIntegrity.appRecognitionVerdict` is exactly `PLAY_RECOGNIZED`;
- `appIntegrity.packageName` equals the configured package;
- `appIntegrity.certificateSha256Digest` contains the configured Base64URL SHA-256 signing-certificate digest.

`createPlayIntegrityRequestHash(challenge, requestPayload)` computes Base64URL(SHA-256(challenge bytes || `0x00` || RFC 8785 canonical JSON request payload)). Use the same value as `requestHash` in the Android Standard Integrity request and in the server verifier. The challenge should be random, single-use and at least 16 bytes. Never include plaintext secrets or personal data in Google's `requestHash`.

`GooglePlayIntegrityApiDecoder` composes an injected `GoogleOAuthClient` with an injectable `GooglePlayIntegrityTransport`. The default fetch transport calls Google's `decodeIntegrityToken` endpoint; the OAuth client must obtain an access token with the `https://www.googleapis.com/auth/playintegrity` scope and appropriate Play Console / Cloud project permissions. No OAuth credentials or service-account JSON are stored in this package. Tests inject fake OAuth and transport clients and do not call Google.

Google's standard API provides replay protection for integrity tokens. The Control Plane must still issue and consume its own one-time challenge for the protected application request and keep the expected request hash bound to the exact action.

## Integration contract

- Persist Apple `keyId`, `publicKeySpki`, environment, and the last accepted counter per app/device association. Prevent the same attested key from being registered to another account.
- On Apple assertion success, atomically compare the stored counter to `expectedCounter` and write the returned counter together with the protected mutation. Never update the counter before verification succeeds.
- Consume enrollment/assertion challenges once, scoped to the application and operation.
- Google OAuth, token decoding and package/certificate allowlists are configured by the Control Plane. The verifier is stateless and performs no database writes.
- Treat verifier exceptions as rejection. Do not log raw attestation objects, assertions, clientData, Play Integrity tokens, OAuth access tokens or receipts.

## Build and tests

```sh
bun run typecheck
bun test
bun run build
```

The Apple enrollment test uses Apple's published attestation fixture. Its leaf certificate was valid only from 2026-04-20 through 2026-04-23, so the test injects a clock inside that period. Production verification always uses the verifier's current clock. Assertion tests generate P-256 keys locally. Google tests inject decoded payloads, OAuth clients and fake HTTP transports; no Google network request is made.

## Limitations

- Node.js 22 or newer is required.
- Apple chain validation is pinned to the current Apple App Attestation Root CA and current two-certificate `x5c` shape. Apple certificate-chain format or root rotation requires a reviewed package update.
- Apple revocation checking, Apple receipt validation, and fraud metric requests are outside this package.
- Apple launch-category and bundle-version extensions are optional because older iOS releases omit them; applications that require iOS 27+ signals should set `requireAuthenticatorExtensions: true` and configure allowlists.
- Google Play Integrity decoding requires a live Google OAuth client and network transport in production. The package validates the standard API's decoded claims; it does not locally decrypt or verify Google's encrypted token format.
- The Control Plane is responsible for challenge lifecycle, tenant/app scoping, rate limits, key ownership, atomic counter persistence and authorization decisions.
