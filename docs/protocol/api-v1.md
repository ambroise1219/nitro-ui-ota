# Control Plane HTTP API v1

Reference for the routes registered at `be09a1c`. See [protocol semantics](v1.md), [server](../../apps/control-plane/src/server.ts), [release lifecycle](../../apps/control-plane/src/release-lifecycle.ts), [artifact capabilities](../../apps/control-plane/src/artifact-downloads.ts), [auth](../../apps/control-plane/src/auth.ts) and [shared schemas](../../packages/protocol/src/index.ts). Examples are synthetic and must not be used as production credentials, attestation proofs or deployable mobile code.

## Transport, authentication and versions

Use HTTPS in production. JSON requests use `Content-Type: application/json`; upload is raw `application/octet-stream`. Admin requests require `Authorization: Bearer $OTA_TOKEN`. Tokens are provisioned out of band; their format is `ota1.<organization UUID>.<43-character base64url secret>`. The token's hash, active state, expiry and scopes are checked in its organization; a project-bound token is restricted to that project. No organization header or body field selects the tenant. Unknown/out-of-scope resources use the applicable unknown-resource response, not cross-tenant details. A project-scoped token cannot create projects. Each route requires its named scope; scopes do not implicitly grant others.

Public routes do not use admin tokens. Challenge issuance is public and rate-limited; registration/update/events require native provider proofs as specified below. Artifact URLs are short-lived bearer capabilities, not authenticated with admin tokens or device proofs at fetch time. Never log their query strings. Native clients must verify both signatures and artifact hashes even over HTTPS.

API version is in the URL; the OpenAPI info version is 1.0.0. There is no header negotiation. Version column below identifies literal `schemaVersion: 1` fields, not a required extra field for every request. Unless indicated, request/response objects do not have that field. Successful admin responses are direct DTOs, not wrapped in an `ok` or `data` envelope (except paginated lists). The CLI's JSON envelope is not the HTTP wire format.

### Common response and validation rules

Explicit errors use `{"error":{"code":"VALIDATION_ERROR","message":"The request payload is invalid."}}`. The protocol permits an optional correlationId within error, but the current handlers do not populate it. Never rely on exact message text. Common error statuses: 400 VALIDATION_ERROR (schema failure), 413 PAYLOAD_TOO_LARGE (body limit), 500 INTERNAL_ERROR (unexpected failure). Unsupported content types and other framework/parser exceptions are not guaranteed dedicated codes; unmatched routes use framework not-found handling. Admin additionally uses 401 UNAUTHENTICATED and 403 INSUFFICIENT_SCOPE. Unique-key conflicts on writes can return 409 CONFLICT. The matrix lists explicit route-specific conditions, in addition to common errors; it does not imply every common error can arise for a bodyless route.

JSON body limit is 64 KiB by default, 128 KiB for registration/update-check/events, and 64 MiB for raw upload. Unknown fields are rejected by the closed schemas; the runtime descriptor and nested client objects are additionally checked by runtime validators. For projects/applications, limit is an integer 1–100 (default 50), cursor max length 512 and opaque. All other admin lists return at most 100 items; no nextCursor for them. No generalized idempotency key. Upload retry with identical bytes/metadata is supported while mutable; finalization of an already-ready release returns its stored signed manifest. Retry other mutations with care.

## Matrice des endpoints

Admin paths below beginning with `A` expand to **`/api/v1/admin/applications/{applicationId}`**; paths beginning with `C` expand to **`/api/v1/client`**. All applicationId/channelId route parameters are internal UUIDs. Release IDs use `rel_` (not the internal release UUID). All methods are explicit registered routes; Fastify may expose automatic HEAD counterparts for GET, which are not separately versioned application contracts.

| Method and path | Auth / required scope | Request → success status and body | Version fields | Additional explicit errors |
|---|---|---|---|---|
| GET /healthz | None | — → 200 status ok | — | — |
| GET /readyz | None | — → 200 status ready | — | 503 status not-ready and reason (not standard error) |
| GET /openapi.json | None | — → 200 OpenAPI document | info.version 1.0.0 | — |
| GET /api/v1/admin/projects | ota.read | limit, cursor → 200 {data: Project[], nextCursor} | — | 400 INVALID_CURSOR |
| POST /api/v1/admin/projects | ota.apps.manage | {name,slug} → 201 Project | — | 403 PROJECT_SCOPE_DENIED; 409 CONFLICT |
| GET /api/v1/admin/applications | ota.read | limit,cursor → 200 {data: ApplicationDTO[],nextCursor} | — | 400 INVALID_CURSOR |
| POST /api/v1/admin/applications | ota.apps.manage | application spec → 201 ApplicationDTO | — | 400 VALIDATION_ERROR; 404 PROJECT_UNKNOWN; 409 CONFLICT |
| POST A/runtimes | ota.apps.manage | {descriptor: SignedRuntimeRegistration} → 201 RuntimeProfile | descriptor and descriptor.runtime v1; response descriptor v1 | 404 APPLICATION_UNKNOWN / APPLICATION_PLATFORM_UNKNOWN; 422 RUNTIME_DESCRIPTOR_INVALID / RUNTIME_IDENTITY_MISMATCH; 409 CONFLICT; 503 RUNTIME_DESCRIPTOR_VERIFICATION_UNAVAILABLE |
| POST A/releases | ota.releases.publish | {platform,runtimeFingerprint,sourceCommit,buildId} → 201 Release | — | 404 APPLICATION_UNKNOWN / RUNTIME_UNKNOWN; 409 CONFLICT |
| GET A/releases | ota.read | — → 200 {items: Release[]} | — | 404 APPLICATION_UNKNOWN |
| PUT A/releases/{releaseId}/artifacts/{sha256} | ota.releases.publish | raw bytes and headers → 201 Artifact, or 200 identical retry | — | 404 APPLICATION_UNKNOWN / RELEASE_UNKNOWN / ARTIFACT_UNKNOWN; 400 ARTIFACT_INVALID; 422 ARTIFACT_INVALID / ARTIFACT_LIMIT; 409 RELEASE_IMMUTABLE / ARTIFACT_CONFLICT / CONFLICT; 503 ARTIFACT_STORAGE_UNAVAILABLE / ARTIFACT_STORAGE_ERROR |
| POST A/releases/{releaseId}/validate | ota.releases.publish | {} → 200 SignedReleaseManifest | response v1 | 404 APPLICATION_UNKNOWN / RELEASE_UNKNOWN; 409 RELEASE_NOT_UPLOADED / CONFLICT; 422 ARTIFACT_INVALID; 503 ARTIFACT_STORAGE_UNAVAILABLE / ARTIFACT_STORAGE_ERROR / SIGNER_UNAVAILABLE |
| GET A/channels | ota.read | — → 200 {items: Channel[]} | — | 404 APPLICATION_UNKNOWN |
| POST A/channels | ota.deployments.manage | {platform,environment,name} → 201 Channel | — | 404 APPLICATION_UNKNOWN / PLATFORM_OR_ENVIRONMENT_UNKNOWN; 409 CONFLICT |
| POST A/channels/{channelId}/publish | ota.releases.publish | {releaseId,rolloutPercentage,distributionProfile,changeClass} → 201 Deployment | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN / RELEASE_UNKNOWN; 409 RELEASE_NOT_READY / PLATFORM_MISMATCH / SEQUENCE_EXHAUSTED / CONFLICT; 422 POLICY_REJECTED; 503 DISTRIBUTION_POLICY_UNAVAILABLE |
| PATCH A/channels/{channelId}/rollout | ota.deployments.manage | {rolloutPercentage,rolloutPaused} → 201 new Deployment | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN / DEPLOYMENT_UNKNOWN / RELEASE_UNKNOWN; 409 RELEASE_NOT_READY / PLATFORM_MISMATCH / SEQUENCE_EXHAUSTED / CONFLICT; 422 POLICY_REJECTED; 503 DISTRIBUTION_POLICY_UNAVAILABLE |
| POST A/channels/{channelId}/rollback | ota.deployments.rollback | {releaseId} → 201 new Deployment | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN / DEPLOYMENT_UNKNOWN / RELEASE_UNKNOWN; 409 ROLLBACK_INCOMPATIBLE / ROLLBACK_TARGET_UNHEALTHY / RELEASE_NOT_READY / PLATFORM_MISMATCH / SEQUENCE_EXHAUSTED / CONFLICT; 422 POLICY_REJECTED; 503 DISTRIBUTION_POLICY_UNAVAILABLE |
| GET A/channels/{channelId}/deployments | ota.read | — → 200 {items: Deployment[]} | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN |
| GET A/channels/{channelId}/metrics | ota.read | — → 200 {counts: Record<EventType,number>} | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN |
| GET A/channels/{channelId}/installations?deploymentId&state&limit&cursor | ota.read | — → 200 {deploymentId, data: [{installationId, platform, lastSeenAt, offeredAt\|null, releaseId\|null, state, lastEvent: {type, errorCode\|null, occurredAt}\|null}], nextCursor\|null} | — | 400 INVALID_CURSOR; 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN / DEPLOYMENT_UNKNOWN |
| GET A/installations/{installationId}/events?limit&cursor | ota.read | — → 200 {data: [{eventId, type, errorCode\|null, deploymentId\|null, releaseId\|null, runtimeFingerprint, occurredAt, detail\|null}], nextCursor\|null} | — | 400 INVALID_CURSOR; 404 APPLICATION_UNKNOWN / INSTALLATION_UNKNOWN |
| GET A/channels/{channelId}/errors?deploymentId | ota.read | — → 200 {deploymentId, counts: [{type, errorCode\|null, installations}]} | — | 404 APPLICATION_UNKNOWN / CHANNEL_UNKNOWN / DEPLOYMENT_UNKNOWN |
| POST C/attestation-challenge | Public, rate-limited | {} → 201 challenge | response v1 | 429 RATE_LIMITED; 503 RATE_LIMIT_UNAVAILABLE / CLIENT_ATTESTATION_UNAVAILABLE |
| POST C/attestation/register | Apple App Attest enrollment, fresh nonce | registration → 201 registration receipt metadata | both v1 | 401 CLIENT_ATTESTATION_INVALID; 404 APP_UNKNOWN; 409 CLIENT_ATTESTATION_REPLAY / PLATFORM_UNSUPPORTED / CONFLICT; 429 RATE_LIMITED; 503 RATE_LIMIT_UNAVAILABLE / CLIENT_ATTESTATION_UNAVAILABLE |
| POST C/update-check | Fresh native assertion (local bypass below) | update-check request → 200 no-update or update | attestation and signed deployment/release v1 | 401 CLIENT_ATTESTATION_REQUIRED / CLIENT_ATTESTATION_INVALID / CLIENT_ATTESTATION_NOT_REGISTERED; 404 APP_UNKNOWN / CHANNEL_UNKNOWN; 409 CLIENT_ATTESTATION_REPLAY / INSTALLATION_MISMATCH / PLATFORM_UNSUPPORTED / RUNTIME_MISMATCH / BUNDLE_FORMAT_UNSUPPORTED / RELEASE_REVOKED / RELEASE_NOT_READY / POLICY_REJECTED; 429 RATE_LIMITED; 503 RATE_LIMIT_UNAVAILABLE / CLIENT_ATTESTATION_UNAVAILABLE / DISTRIBUTION_POLICY_UNAVAILABLE / SERVICE_UNAVAILABLE |
| POST C/events | Fresh native assertion and registered installation | event batch → 200 {schemaVersion,accepted,duplicates} | batch, attestation, response v1 | 401 CLIENT_ATTESTATION_INVALID / CLIENT_ATTESTATION_NOT_REGISTERED; 404 APP_UNKNOWN; 409 CLIENT_ATTESTATION_REPLAY / PLATFORM_UNSUPPORTED / INSTALLATION_MISMATCH / VALIDATION_ERROR / RUNTIME_MISMATCH / IDEMPOTENCY_CONFLICT; 429 RATE_LIMITED; 503 RATE_LIMIT_UNAVAILABLE / CLIENT_ATTESTATION_UNAVAILABLE |
| GET C/artifacts/{sha256}?expires=…&signature=… | Signed capability | — → 200 raw bytes | HMAC domain ota-artifact-v1 | 404 ARTIFACT_UNKNOWN; 503 SERVICE_UNAVAILABLE |

The download 404 deliberately conflates invalid, expired or absent capability, unavailable configuration and missing object. Readiness checks the three database roles, not end-to-end provider/storage readiness. The root OpenAPI document is generated from registered route schemas; it is not a substitute for the shared validators or this behavioral reference.

## Administrative request and response examples

Use the following shell setup, with operator-supplied values (example origin only):

```sh
BASE=https://ota.example.test
# Set OTA_TOKEN securely outside the shell history.
admin() { curl --fail-with-body -sS -H "Authorization: Bearer $OTA_TOKEN" "$@"; }
admin "$BASE/api/v1/admin/projects?limit=50"
admin -X POST "$BASE/api/v1/admin/projects" -H 'Content-Type: application/json' \
  -d '{"name":"Example Mobile","slug":"example-mobile"}'
admin "$BASE/api/v1/admin/applications?limit=50"
```

Project response (201), or an element of project list:

```json
{"id":"123e4567-e89b-42d3-a456-426614174001","name":"Example Mobile","slug":"example-mobile","createdAt":"2026-12-10T12:00:00Z"}
```

Paginated collection shape (200; empty page):

```json
{"data":[],"nextCursor":null}
```

Create application request, POST /api/v1/admin/applications (name 1–120 chars; slug 1–64; one entry per platform; applicationIdentifier 3–255 chars matching the server pattern):

```json
{
  "projectId": "123e4567-e89b-42d3-a456-426614174001",
  "name": "Example App",
  "slug": "example-app",
  "platforms": [
    {"platform":"ios","applicationIdentifier":"com.example.fixture","attestationConfig":{"teamId":"ABCDE12345","appAttestEnvironment":"production"}},
    {"platform":"android","applicationIdentifier":"com.example.fixture","attestationConfig":{"signingCertificateSha256":"abababababababababababababababababababababababababababababababab"}}
  ]
}
```

iOS requires teamId (server create schema 10–20 characters; NitroUI runtime validator requires 10 uppercase alphanumeric characters) and appAttestEnvironment (development/production), never the Android certificate field. Android requires lowercase raw certificate SHA-256 and forbids iOS fields. The server creates development/staging/production environments and a same-named default channel in each per platform. Response (201) or element of application list (200): note `platforms` is an array of strings and there is no `status` in this HTTP DTO, unlike the shared internal ApplicationSchema.

```json
{"id":"123e4567-e89b-42d3-a456-426614174000","projectId":"123e4567-e89b-42d3-a456-426614174001","publicId":"app_pub_1234567890abcdef","name":"Example App","slug":"example-app","platforms":["ios","android"],"createdAt":"2026-12-10T12:00:00Z"}
```

For all subsequent admin examples, substitute the **returned** UUIDs, release IDs and fingerprint in your environment:

```sh
APP=123e4567-e89b-42d3-a456-426614174000
CHANNEL=123e4567-e89b-42d3-a456-426614174002
A="$BASE/api/v1/admin/applications/$APP"
```

### Inscription signée du runtime

Set `OTA_RUNTIME_TRUST_FILE` on the server to a JSON mapping of lowercase application UUIDs to mappings of keyId → trusted Ed25519 SPKI PEM public key. No private key in this file. Generate runtime.json from the native adapter, not from a manually edited JSON object. The runtime UUID, bundle/package and signing identity must match the registered application/platform. Sign offline using the build private key in a protected file (`OTA_BUILD_SIGNING_KEY_FILE`, owner only, not config or HTTP payload). The CLI uses the complete signed descriptor, not a short fingerprint-only DTO.

```sh
ota runtime sign ./native-output/runtime.json build-ci ./runtime-envelope.json
ota runtime register ./runtime-envelope.json
# Equivalent HTTP; runtime-envelope.json is the signed inner descriptor.
jq '{descriptor:.}' runtime-envelope.json > register-runtime.json
admin -X POST "$A/runtimes" -H 'Content-Type: application/json' --data-binary @register-runtime.json
```

Use one registration method, not both: duplicate runtime creation can return 409 CONFLICT. Example full wire body (synthetic signed data; a real operator must use their own trusted public key and actual build descriptor):

```json
{
  "descriptor": {
    "schemaVersion": 1,
    "applicationId": "123e4567-e89b-42d3-a456-426614174000",
    "runtime": {
      "schemaVersion": 1,
      "application": {
        "id": "123e4567-e89b-42d3-a456-426614174000",
        "bundleIdentifier": "com.example.fixture"
      },
      "platform": {
        "os": "ios",
        "architectures": [
          "arm64"
        ],
        "minimumOsVersion": "16.0"
      },
      "nativeBuild": {
        "version": "1.2.3",
        "build": "42",
        "configurationSha256": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
        "signing": {
          "profile": "production",
          "teamId": "ABCDE12345",
          "applicationIdentifierPrefix": "ABCDE12345",
          "packageName": null,
          "certificateSha256": null
        }
      },
      "runtime": {
        "bundleFormat": "hermes-hbc-v1",
        "nitroUI": {
          "cliVersion": "0.3.0",
          "bundlerVersion": "0.3.0",
          "coreVersion": "0.3.0",
          "runtimeVersion": "0.3.0",
          "rendererVersion": "0.3.0",
          "navigationVersion": "0.3.0",
          "layoutVersion": "0.3.0",
          "layoutProviderVersion": "0.3.0",
          "networkingVersion": "0.3.0",
          "hermesPackageVersion": "0.3.0"
        },
        "reactVersion": "19.3.0",
        "nativeModules": [
          {
            "name": "CameraModule",
            "packageName": "@example/camera",
            "version": "2.1.0",
            "sourceSha256": "sha256:7777777777777777777777777777777777777777777777777777777777777777"
          }
        ],
        "hermes": {
          "frameworkId": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
          "frameworkSourceSha256": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
          "compilerVersion": "260318099.0.0",
          "compilerSha256": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
          "bytecodeVersion": 100,
          "compilerFlags": [
            "-O",
            "-g0",
            "-emit-binary"
          ],
          "staticCompilerVersion": "Static Hermes JS Compiler v0.0",
          "staticCompilerSha256": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
          "staticCompilerFlags": [
            "-O",
            "-g0",
            "-w",
            "-emit-c"
          ]
        },
        "build": {
          "packageManager": "bun@1.4.5",
          "bunVersion": "1.4.5",
          "lockfileSha256": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
          "patches": [],
          "plugins": [
            "nitro-ui-bundler/inlinePlatform",
            "nitro-ui-bundler/nativeAssets"
          ],
          "reactCompiler": true
        },
        "assets": {
          "resolverVersion": 1,
          "nativeAssetsSha256": "sha256:6666666666666666666666666666666666666666666666666666666666666666"
        },
        "manifest": {
          "schemaVersion": 1
        }
      },
      "fingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9"
    },
    "keyId": "build-doc-example",
    "signature": {
      "algorithm": "Ed25519",
      "keyId": "build-doc-example",
      "signature": "u-itsIOfMnjVjNihs52CZ2J-YpgjlfH0tiOIwxBjVVFd2Nks3TwLWEz8py8_mah0R4mzC-Y9c3LZnZScp6d2Dg"
    }
  }
}
```

The 201 RuntimeProfile response contains the entire validated runtime.json in descriptor (without the provenance envelope). Given the full example request body above saved as register-runtime.json, this command constructs the exact example response JSON, without eliding any nested fields:

```sh
jq ' .descriptor as $d | {id:"123e4567-e89b-42d3-a456-426614174003",applicationId:$d.applicationId,platform:$d.runtime.platform.os,fingerprint:$d.runtime.fingerprint,bundleFormat:$d.runtime.runtime.bundleFormat,frameworkId:$d.runtime.runtime.hermes.frameworkId,descriptor:$d.runtime,createdAt:"2026-12-10T12:00:00Z"}' register-runtime.json
```

The id and createdAt are assigned by the actual server.

Example build public key (only for verifying the synthetic registration above):

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAD4PMgSaxuiwG8Phm3YYTcuB+CRD3J3nDrRRSbUl9pNM=
-----END PUBLIC KEY-----
```

The example fingerprint is `sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9`.

## Release lifecycle examples

Create release request (POST A/releases, 201):

```json
{
  "platform": "ios",
  "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
  "sourceCommit": "deadbeef",
  "buildId": "build-1"
}
```

Release response (201; an element of GET A/releases, 200):

```json
{
  "id": "123e4567-e89b-42d3-a456-426614174004",
  "releaseId": "rel_example123",
  "applicationId": "123e4567-e89b-42d3-a456-426614174000",
  "platform": "ios",
  "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
  "bundleFormat": "hermes-hbc-v1",
  "status": "draft",
  "createdAt": "2026-12-10T12:00:00Z"
}
```

Artifact response (201 or 200):

```json
{
  "artifactId": "sha256:640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
  "kind": "bundle",
  "sha256": "640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
  "size": 15,
  "contentType": "application/vnd.hermes.bytecode",
  "path": "sha256/64/640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02"
}
```

## Exemples signés

The following two signatures verify with the synthetic public key below. These are offline schema/cryptographic examples, not live release records. The artifact digest covers the literal UTF-8 bytes `ota-doc-example` (no newline); it is **not executable HBC**. In a real upload use the actual NitroUI bundle.

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAAh8pHKG1JmXqYrga90H0Lr51fWmqQZVmczsKQ0EZIw4=
-----END PUBLIC KEY-----
```

SignedReleaseManifest (200 from validate, and the release member of update-check):

```json
{
  "schemaVersion": 1,
  "releaseId": "rel_example123",
  "application": {
    "publicId": "app_pub_1234567890abcdef",
    "platform": "ios"
  },
  "runtime": {
    "fingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
    "bundleFormat": "hermes-hbc-v1",
    "frameworkId": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  },
  "artifacts": [
    {
      "artifactId": "sha256:640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
      "kind": "bundle",
      "sha256": "640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
      "size": 15,
      "contentType": "application/vnd.hermes.bytecode",
      "path": "sha256/64/640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02"
    }
  ],
  "createdAt": "2026-12-10T12:00:00Z",
  "source": {
    "commit": "deadbeef",
    "buildId": "build-1"
  },
  "keyId": "release-doc-example",
  "signature": {
    "algorithm": "Ed25519",
    "keyId": "release-doc-example",
    "signature": "uaQAr2W10qC186vVE6pFypKrRDRyPWZaO5iofxQsig590Ufi6cWyZhEoeXzxOPI65uYn3BgQzdfDGZqHeLtZBg"
  }
}
```

SignedDeploymentEnvelope (deployment member of update-check, not the admin Deployment DTO):

```json
{
  "schemaVersion": 1,
  "deploymentId": "dep_example123",
  "applicationPublicId": "app_pub_1234567890abcdef",
  "platform": "ios",
  "environment": "staging",
  "channel": "preview",
  "sequence": 1,
  "releaseId": "rel_example123",
  "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
  "rollout": {
    "id": "rollout_example123",
    "percentage": 10,
    "paused": false
  },
  "policy": {
    "distributionProfile": "internal",
    "changeClass": "bug-fix"
  },
  "issuedAt": "2026-12-10T12:05:00Z",
  "expiresAt": "2026-12-11T12:05:00Z",
  "keyId": "release-doc-example",
  "signature": {
    "algorithm": "Ed25519",
    "keyId": "release-doc-example",
    "signature": "9QZLwuPCY6Jrp1T3xrI0n7O5TaZuQ7XAg9_-F82kArP1rWY3p1-3Uf1JX5Fd58rpDYBIz1P1UriicMTsZ38KBw"
  }
}
```

DownloadArtifact (one element of update-check artifacts; capability shown for illustration, expired and unusable):

```json
{
  "artifactId": "sha256:640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
  "url": "https://ota.example.test/api/v1/client/artifacts/640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02?expires=1796904600&signature=9SF3HJv_ZQR-RiZYk3npLdgixG6uf0ZY6niHki5VQlc",
  "expiresAt": "2026-12-10T12:10:00Z"
}
```

### Upload and finalize

Use a real native-compatible HBC bundle. In this shell example compute the digest from the actual bytes, not from the synthetic examples above. Substitute the releaseId returned by creation. All three metadata headers are required. The digest in the path and header size must match the body exactly.

```sh
RELEASE=rel_example123 # replace with returned releaseId
FILE=./ota-build/main.hbc
SHA=$(shasum -a 256 "$FILE" | cut -d ' ' -f 1)
SIZE=$(wc -c < "$FILE" | tr -d '[:space:]')
admin -X PUT "$A/releases/$RELEASE/artifacts/$SHA" \
  -H 'Content-Type: application/octet-stream' \
  -H 'x-ota-artifact-kind: bundle' \
  -H "x-ota-artifact-size: $SIZE" \
  -H 'x-ota-artifact-content-type: application/vnd.hermes.bytecode' \
  --data-binary @"$FILE"
admin -X POST "$A/releases/$RELEASE/validate" \
  -H 'Content-Type: application/json' -d '{}'
admin "$A/releases"
```

Create the draft with the exact runtime fingerprint from the registered native build; sourceCommit and buildId are nonempty strings up to 128 characters. Use POST /releases with the JSON shown above. Upload transitions draft to uploaded. Retry of an already-linked artifact returns 200 only when metadata matches and release is still draft/uploaded. The release allows at most one bundle; validate requires exactly one. The server re-reads each stored artifact and checks size and hash, then signs and stores the immutable manifest; status transitions to ready within the transaction. The response to validate is the signed manifest itself, not a release DTO or a URL. A ready release returns the existing signed manifest on subsequent validation. The CLI can verify this manifest against trusted release keys and local content-addressed artifacts before writing manifest.json.

Release list response (200, example empty): `{"items":[]}`. Release status values in the schema are draft, uploaded, validating, ready, rejected, revoked; not all have an administrative transition route. There is no revoke/delete route.

### Channels, deployments, rollout and rollback

The channel is a platform/environment/name tuple; an environment must already exist. List before creating to discover default channels. POST A/channels request:

```json
{"platform":"ios","environment":"staging","name":"preview"}
```

Response (201; an element of GET A/channels, 200):

```json
{"id":"123e4567-e89b-42d3-a456-426614174002","applicationId":"123e4567-e89b-42d3-a456-426614174000","platform":"ios","environment":"staging","name":"preview","createdAt":"2026-12-10T12:00:00Z"}
```

Publish request (POST A/channels/{channelId}/publish):

```json
{"releaseId":"rel_example123","rolloutPercentage":10,"distributionProfile":"internal","changeClass":"bug-fix"}
```

Response (201; also an element of deployment history). This is the admin DTO, not the signed client envelope:

```json
{"id":"123e4567-e89b-42d3-a456-426614174005","deploymentId":"dep_example123","applicationId":"123e4567-e89b-42d3-a456-426614174000","channelId":"123e4567-e89b-42d3-a456-426614174002","releaseId":"rel_example123","sequence":1,"status":"active","rolloutPercentage":10,"rolloutPaused":false,"createdAt":"2026-12-10T12:05:00Z"}
```

Both rollout fields are required by PATCH A/channels/{channelId}/rollout; percentage is an integer 0–100. Example update and pause:

```json
{"rolloutPercentage":50,"rolloutPaused":true}
```

A successful change returns 201 with a new Deployment DTO, higher sequence, rolloutPercentage=50 and rolloutPaused=true. The implementation creates a row with status active even when rolloutPaused is true; clients must honor the flag. Resume with rolloutPaused=false. Deployment status schema also allows paused, completed and superseded; changing rollout supersedes the previous active/paused deployment. The channel has one current deployment, not independent pointers per runtime.

Rollback request (POST A/channels/{channelId}/rollback):

```json
{"releaseId":"rel_previous123"}
```

The target must be a different ready release on the same runtime, with an earlier deployment in this channel having a startup_confirmed event for an installation and no subsequent startup_failed or rollback for that same installation/deployment. It returns 201 with a new Deployment, new sequence, target releaseId, percentage 100 and rolloutPaused=false. It is not an arbitrary historical pointer reset. Distribution policy is re-evaluated. The allowed distribution profiles are internal, app-store-public, google-play-public; allowed schema change classes are bug-fix, feature, ui-only, asset-only, security-patch, native, permission, sdk, but the last three are rejected by policy. Public-store policy approval requires an injected evaluator; the standard process does not configure one. No approval ID is supplied by the publisher.

```sh
admin "$A/channels"
admin -X POST "$A/channels" -H 'Content-Type: application/json' \
  -d '{"platform":"ios","environment":"staging","name":"preview"}'
admin -X POST "$A/channels/$CHANNEL/publish" -H 'Content-Type: application/json' \
  -d '{"releaseId":"rel_example123","rolloutPercentage":10,"distributionProfile":"internal","changeClass":"bug-fix"}'
admin -X PATCH "$A/channels/$CHANNEL/rollout" -H 'Content-Type: application/json' \
  -d '{"rolloutPercentage":50,"rolloutPaused":true}'
admin "$A/channels/$CHANNEL/deployments"
admin "$A/channels/$CHANNEL/metrics"
# Only after a different release has been confirmed healthy and meets rollback conditions:
admin -X POST "$A/channels/$CHANNEL/rollback" -H 'Content-Type: application/json' \
  -d '{"releaseId":"rel_previous123"}'
```

Channel and deployment lists have the same direct `{"items":[]}` empty shape as release lists. History orders descending by sequence. Channel metrics count distinct installation IDs per event type across deployments in that channel; keys with no matching event are absent. Example 200:

```json
{"counts":{"activation_pending":4,"startup_confirmed":3,"startup_failed":1}}
```

### Installations of a channel

`deploymentId` defaults to the channel's current (active or paused) deployment. A channel's installations are those that received at least one of its deployments. `state` is derived only from events carrying the target deployment, taking the most advanced state reached rather than the latest timestamp, because batched events arrive out of order: `confirmed` > `rolled_back` > `failed` (signature, hash, compatibility or startup failure) > `rejected` > `pending` > `downloaded` > `downloading` > `offered` (received, no event yet) > `not_offered` (seen on the channel, has not checked for updates since this deployment). `lastEvent` is the most recent event across all deployments. Pages sort by `lastSeenAt` descending then `installationId`; `limit` is 1–100 (default 50) and `nextCursor` is opaque. `errors` counts distinct installations per failure type and error code for one deployment, with `errorCode: null` kept as its own group.

## Client request and response examples

The client paths below do not require an admin bearer. See [protocol attestation semantics](v1.md#5-attestation-native-et-update-check) for canonical request binding. The illustrative challenge values below are syntactically valid, but expired and not issued by a running server. The example Apple proof strings are canonical Base64 of synthetic text, not valid CBOR or authentic proofs; the Google token is a placeholder. Replace with real provider-generated proof values and key identifiers. Do not submit the same challenge across the examples.

### Challenge

POST /api/v1/client/attestation-challenge with `{}` (201). The returned nonce is a canonical Base64URL representation of 32 random bytes, 43 chars without padding. Challenge ID is a UUID. Expiry is five minutes after creation.

```json
{"schemaVersion":1,"challengeId":"123e4567-e89b-42d3-a456-426614174010","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expiresAt":"2026-12-10T12:05:00Z"}
```

### Apple App Attest enrollment

POST /api/v1/client/attestation/register (iOS only), before using assertions. Hash the decoded challenge nonce as specified in v1.md. The opaque attestationObject is the native CBOR attestation encoded as canonical standard Base64 (with padding when required). The verifier requires keyId to be a canonical standard Base64 SHA-256 digest of 32 bytes (44 characters, final =), not merely an arbitrary string allowed by the HTTP length check. Registration body:

```json
{
  "schemaVersion":1,
  "applicationPublicId":"app_pub_1234567890abcdef",
  "platform":"ios",
  "installationId":"installation-example-001",
  "challengeId":"123e4567-e89b-42d3-a456-426614174010",
  "nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "keyId":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
  "attestationObject":"c3ludGhldGljIGF0dGVzdGF0aW9uIG9iamVjdCwgbm90IENCT1I="
}
```

Response 201 (no raw receipt or public key is returned):

```json
{"schemaVersion":1,"applicationPublicId":"app_pub_1234567890abcdef","platform":"ios","installationId":"installation-example-001","keyId":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=","publicKeySha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","registeredAt":"2026-12-10T12:01:00Z"}
```

### Update-check

POST /api/v1/client/update-check. Required: applicationPublicId, platform, environment, channel, runtimeFingerprint, bundleFormat, installationId. Optional: nativeVersion/nativeBuild (max 80 chars each), currentReleaseId, capabilities (max 64, strings 1–80). Attestation is schema-optional but required by the server outside the narrow local-development bypass. The attestation object has schemaVersion, provider, challengeId, nonce, token (1–8192 chars), and keyId (required for Apple, forbidden for Google). Apple token is the canonical standard Base64 CBOR assertion; Android token is the opaque Play Integrity token. Use a fresh challenge and bind the complete actual request before producing the provider proof.

iOS request:
```json
{
  "applicationPublicId": "app_pub_1234567890abcdef",
  "platform": "ios",
  "environment": "staging",
  "channel": "preview",
  "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
  "bundleFormat": "hermes-hbc-v1",
  "nativeVersion": "1.2.3",
  "nativeBuild": "42",
  "installationId": "installation-example-001",
  "capabilities": [
    "hbc"
  ],
  "attestation": {
    "schemaVersion": 1,
    "provider": "apple-app-attest",
    "challengeId": "123e4567-e89b-42d3-a456-426614174011",
    "nonce": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
    "token": "c3ludGhldGljIGFzc2VydGlvbiwgbm90IENCT1I=",
    "keyId": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
  }
}
```

Android uses the same top-level fields but platform is android, the fingerprint must come from the registered Android runtime (not the iOS example), and its attestation object has this exact shape:
```json
{
  "schemaVersion": 1,
  "provider": "google-play-integrity",
  "challengeId": "123e4567-e89b-42d3-a456-426614174012",
  "nonce": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
  "token": "OPAQUE_PLAY_INTEGRITY_TOKEN"
}
```

No-update response (200):
```json
{
  "status": "no-update"
}
```

Update response (200, complete synthetic example):
```json
{
  "status": "update",
  "deployment": {
    "schemaVersion": 1,
    "deploymentId": "dep_example123",
    "applicationPublicId": "app_pub_1234567890abcdef",
    "platform": "ios",
    "environment": "staging",
    "channel": "preview",
    "sequence": 1,
    "releaseId": "rel_example123",
    "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
    "rollout": {
      "id": "rollout_example123",
      "percentage": 10,
      "paused": false
    },
    "policy": {
      "distributionProfile": "internal",
      "changeClass": "bug-fix"
    },
    "issuedAt": "2026-12-10T12:05:00Z",
    "expiresAt": "2026-12-11T12:05:00Z",
    "keyId": "release-doc-example",
    "signature": {
      "algorithm": "Ed25519",
      "keyId": "release-doc-example",
      "signature": "9QZLwuPCY6Jrp1T3xrI0n7O5TaZuQ7XAg9_-F82kArP1rWY3p1-3Uf1JX5Fd58rpDYBIz1P1UriicMTsZ38KBw"
    }
  },
  "release": {
    "schemaVersion": 1,
    "releaseId": "rel_example123",
    "application": {
      "publicId": "app_pub_1234567890abcdef",
      "platform": "ios"
    },
    "runtime": {
      "fingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
      "bundleFormat": "hermes-hbc-v1",
      "frameworkId": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    },
    "artifacts": [
      {
        "artifactId": "sha256:640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
        "kind": "bundle",
        "sha256": "640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
        "size": 15,
        "contentType": "application/vnd.hermes.bytecode",
        "path": "sha256/64/640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02"
      }
    ],
    "createdAt": "2026-12-10T12:00:00Z",
    "source": {
      "commit": "deadbeef",
      "buildId": "build-1"
    },
    "keyId": "release-doc-example",
    "signature": {
      "algorithm": "Ed25519",
      "keyId": "release-doc-example",
      "signature": "uaQAr2W10qC186vVE6pFypKrRDRyPWZaO5iofxQsig590Ufi6cWyZhEoeXzxOPI65uYn3BgQzdfDGZqHeLtZBg"
    }
  },
  "artifacts": [
    {
      "artifactId": "sha256:640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02",
      "url": "https://ota.example.test/api/v1/client/artifacts/640889ccdf96fc77f9f24269677f45a8d23a41260da06917eb9d8913e9001f02?expires=1796904600&signature=9SF3HJv_ZQR-RiZYk3npLdgixG6uf0ZY6niHki5VQlc",
      "expiresAt": "2026-12-10T12:10:00Z"
    }
  ]
}
```

## Client events

POST /api/v1/client/events after a successful attested update-check registered the installation and delivered the referenced deployment. The batch is signed by a fresh native provider proof over the event binding described in v1.md. The example illustrates a health confirmation:
```json
{
  "schemaVersion": 1,
  "applicationPublicId": "app_pub_1234567890abcdef",
  "platform": "ios",
  "installationId": "installation-example-001",
  "events": [
    {
      "eventId": "event-confirmed-001",
      "installationId": "installation-example-001",
      "deploymentId": "dep_example123",
      "releaseId": "rel_example123",
      "runtimeFingerprint": "sha256:b1c3e599e75c080bdcfd7f74f51eb01f61f93929e04c14efb0c873bc440f89a9",
      "occurredAt": "2026-12-10T12:06:00Z",
      "type": "startup_confirmed"
    }
  ],
  "attestation": {
    "schemaVersion": 1,
    "provider": "apple-app-attest",
    "challengeId": "123e4567-e89b-42d3-a456-426614174013",
    "nonce": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM",
    "token": "c3ludGhldGljIGFzc2VydGlvbiwgbm90IENCT1I=",
    "keyId": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
  }
}
```

Response (200):
```json
{
  "schemaVersion": 1,
  "accepted": 1,
  "duplicates": 0
}
```

Identical retry with a fresh challenge/proof: {"schemaVersion":1,"accepted":0,"duplicates":1}.

Event fields: eventId (8–128 chars), installationId (16–128, equals batch), runtimeFingerprint, occurredAt (timezone required), type, optional deploymentId/releaseId (both required for lifecycle events; both or neither for update_check), optional errorCode, optional detail (1–500 chars, control characters refused; covered by the attestation like every other field). detail is operator diagnostics only: exception class and message, step, HTTP status; never user input, tokens or signed URLs. Events have no other metadata. The server records delivery receipts internally; no receipt field in the payload. The batch is atomic; invalid timestamp, unlinked delivery, wrong runtime/installation or conflicting event ID rejects the batch. Only event IDs are idempotent, not challenges. Allowed event types and errorCode values are defined in ClientEventTypeSchema and ClientErrorCodeSchema in the shared protocol. Error codes such as SIGNATURE_INVALID, ARTIFACT_HASH_MISMATCH and DEPLOYMENT_REPLAY describe client-side failures, not a promised HTTP status.

### Download artifact

Follow the exact URL from update-check before expiresAt. Do not add an Authorization header containing the admin token.

```sh
# DOWNLOAD_URL is the returned capability, not a URL the client constructs.
curl --fail --silent --show-error --output main.hbc "$DOWNLOAD_URL"
```

GET /api/v1/client/artifacts/{sha256}?expires=...&signature=... returns raw bytes (200), Content-Type application/octet-stream, Content-Length, Cache-Control private, no-store and Referrer-Policy no-referrer. Query expires is positive decimal Unix seconds; signature is 43-character canonical Base64URL HMAC-SHA256 over UTF-8 `ota-artifact-v1\n<sha256>\n<expires>`, with a server-owned 32-byte key. The capability is valid only for that digest until expiration (at most 300 seconds from server time), not bound to an installation. The client verifies actual byte length and digest against its already verified manifest. Range requests, resumable downloads and direct S3/CDN URLs are not specified by this implementation.

### Rate limits and local development

Challenge, update-check and events each allow 180 requests per 60-second window per IP and route family; registration allows 30. The rate limiter emits RateLimit-Limit and RateLimit-Remaining, plus Retry-After in seconds on 429; database limiter unavailability fails closed with 503. Artifact fetch is limited by the capability validity, not by these rate-limit counters. Production expects a correctly configured TLS deployment; no automatic forwarding-header trust is configured. Only update-check can bypass native proof, with all four conditions: NODE_ENV is not production, OTA_ALLOW_UNATTESTED_LOCAL=true, request environment=development and source address loopback. This is not a general testing token; events still require attestation in that case.

An application platform created with `attestationConfig.attestationMode: "optional"` (default `"required"`, fixed at creation because app_platforms is immutable):
- update-check and events accept requests without `attestation`, in any environment.
- A proof that is sent is still verified.
- Clients must keep verifying both Ed25519 signatures and every artifact SHA-256.
- Without attestation, events for a platform in `"required"` mode return 401 CLIENT_ATTESTATION_REQUIRED.

### Operational endpoints

```sh
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/readyz"
curl -fsS "$BASE/openapi.json"
```

Health 200: `{"status":"ok"}`. Readiness 200: `{"status":"ready"}`; readiness 503 has `{"status":"not-ready","reason":"admin: ..." }` (reason is DB-role-specific diagnostic text, not an API error). Keep readiness diagnostics within operator infrastructure. OpenAPI exposes registered route schemas, but runtime and cross-field constraints may not be fully represented there.

## Delivered boundaries

Configured filesystem/S3 storage and HMAC download capabilities, release signer and application-scoped runtime trust are wired; missing integrations fail closed. Apple registration/assertion and Google Play Integrity verification are wired, but real credentials/device setup are operator requirements. Google decoder uses OAuth/ADC when enabled, not a local permissive token verifier. It checks request package/hash, timestamp freshness, PLAY_RECOGNIZED verdict, application package and certificate digest; it does not assert device-integrity or account-licensing verdicts. The integration test substitutes the Google decoded-verdict seam; it does not establish a live Google API or physical-device result. Apple's retained receipt is not a completed risk assessment. Public-store evaluator is an injectable interface, not a delivered policy service. There are no HTTP endpoints for creating organizations/tokens, changing environment definitions, managing/revoking signing keys, revoking releases, audit listing, analytics exports or client event retention, and no generic idempotency/retry header.

See [CLI](../../packages/cli/README.md) and [vertical OTA operations](../operations/vertical-ota.md) for configuration and reproducible local lifecycle instructions.
