# @ota/cli

The OTA CLI provides local build, provenance signing, release verification and authenticated Control Plane lifecycle commands. It runs on Node.js 22+ and Bun 1.4.5+; NitroUI bundling itself requires Bun.

## Install and run

From the repository root:

```sh
bun install
bun run --filter @ota/cli build
bun run --filter @ota/cli test
bun run --filter @ota/cli typecheck
```

The built executable is `packages/cli/dist/bin/ota.js`. When installed as a package, its `ota` binary is registered automatically.

## Commands

```sh
ota --help
ota --version
ota doctor
ota projects list
ota projects create "Mobile Apps" mobile-apps
ota apps list
ota apps create ./application.json
ota runtime inspect ./runtime.json
ota release validate ./dist/ota
```

All commands accept `--json`. Use `--config ./ota.config.json` to select a config file. Config paths are resolved relative to the config file.

### Admin API commands

The current Control Plane implements these authenticated workflows:

| Command | Admin API | Required scope |
|---|---|---|
| `projects list` | `GET /api/v1/admin/projects?limit=100` | `ota.read` |
| `projects create <name> <slug>` | `POST /api/v1/admin/projects` | `ota.apps.manage` |
| `apps list` | `GET /api/v1/admin/applications?limit=100` | `ota.read` |
| `apps create <spec.json>` | `POST /api/v1/admin/applications` | `ota.apps.manage` |

Project-scoped tokens can list only their project and its applications. They cannot create projects; the Control Plane enforces that restriction. The list commands return the opaque `nextCursor` when another page is available.

`apps create` accepts a JSON request matching the current Control Plane schema. It requires a project UUID, name, slug and at least one platform. iOS requires a Team ID and App Attest environment. Android requires the public signing certificate SHA-256 digest. Each platform may set `attestationConfig.attestationMode` to `required` (the server default when omitted) or `optional`, which accepts clients without a provider attestation while Ed25519 signatures and SHA-256 checks stay mandatory. See [`examples/application.json`](./examples/application.json). The CLI validates the specification before sending it; tenant and project authorization remain server-side.

### Vertical release workflow

The application identifier passed to admin commands is the **internal UUID**, not the public application ID. The adapter descriptor's `application.id` must be that UUID.

```sh
# Native runtime registration (offline signing; the key is provisioned by CI).
export OTA_BUILD_SIGNING_KEY_FILE=/secure/build-provenance.pem
ota runtime sign ./native-output/runtime.json build-ci ./runtime-envelope.json
ota runtime register ./runtime-envelope.json

# Build against the registered native runtime and its runtime.fingerprint sidecar.
bun packages/cli/dist/bin/ota.js build /path/to/nitro-project ./native-output/runtime.json ./ota-build
ota release prepare ./ota-build ./release
ota release create "$APP_UUID" ./ota-build/runtime.json "$GIT_COMMIT" "$BUILD_ID" --json
# Set RELEASE_ID to the returned releaseId and ARTIFACT_PATH to the path returned by prepare.
ota release upload "$APP_UUID" "$RELEASE_ID" "./release/$ARTIFACT_PATH" bundle application/vnd.hermes.bytecode
ota release finalize "$APP_UUID" "$RELEASE_ID" ./release
ota release validate ./release

# Channel and deployment lifecycle.
ota channels create "$APP_UUID" ios staging preview
ota channels list "$APP_UUID"
ota release list "$APP_UUID"
ota channels publish "$APP_UUID" "$CHANNEL_UUID" "$RELEASE_ID" 10 internal bug-fix
ota rollout set "$APP_UUID" "$CHANNEL_UUID" 50 false
ota rollout set "$APP_UUID" "$CHANNEL_UUID" 50 true
ota channels deployments "$APP_UUID" "$CHANNEL_UUID"
ota channels metrics "$APP_UUID" "$CHANNEL_UUID"
ota rollback "$APP_UUID" "$CHANNEL_UUID" "$PREVIOUS_HEALTHY_RELEASE_ID"
```

The backend owns release signing, policy evaluation, deployment sequence, tenant authorization and rollback eligibility. It permits artifact uploads of up to 64 MiB each and a total release size of 256 MiB. The CLI uploads the same bytes it hashed, with content-addressed paths and the exact artifact kind, size and content-type headers. For additional asset artifacts, stage them in their content-addressed local paths before finalization. `release finalize` calls server validation, verifies the returned signed manifest against the configured release public keys and local artifact bytes, and creates `manifest.json` without overwriting an existing file. If local verification fails after server validation, the server release may already be ready; repair the local directory and retry finalization (the server returns the immutable existing signed manifest).

| Command | API suffix under `/api/v1/admin/applications/{applicationId}` | Scope |
|---|---|---|
| `runtime register` | POST /runtimes | ota.apps.manage |
| `release create` | POST /releases | ota.releases.publish |
| `release list` | GET /releases | ota.read |
| `release upload` | PUT /releases/{releaseId}/artifacts/{sha256} | ota.releases.publish |
| `release finalize` | POST /releases/{releaseId}/validate | ota.releases.publish |
| `channels list` | GET /channels | ota.read |
| `channels create` | POST /channels | ota.deployments.manage |
| `channels publish` | POST /channels/{channelId}/publish | ota.releases.publish |
| `rollout set` | PATCH /channels/{channelId}/rollout | ota.deployments.manage |
| `rollback` | POST /channels/{channelId}/rollback | ota.deployments.rollback |
| `channels deployments` | GET /channels/{channelId}/deployments | ota.read |
| `channels metrics` | GET /channels/{channelId}/metrics | ota.read |

Runtime registration sends `{descriptor: {schemaVersion: 1, applicationId, runtime, keyId, signature}}` to the API. The signature covers all fields of the descriptor except `signature` and uses the build provenance key, distinct from the release signing key. The server must trust the corresponding provenance public key and have its runtime verifier configured. The CLI never sends the private key.

### Workflows that remain unsupported

Login/logout, signing-key administration and direct client event ingestion remain unsupported. Native clients submit attested events; operators use channel metrics and deployment history. There is no standalone release inspect/publish API: use release list, local release validate, or channels publish as appropriate.

## Environment and authentication

Set Admin API credentials in the process environment or CI secret store:

```sh
export OTA_API_URL="https://ota.example.com"
export OTA_TOKEN="<short-lived-admin-token>"
ota apps list --json
```

For offline runtime signing, `OTA_BUILD_SIGNING_KEY_FILE` is a filesystem path, never a PEM value. On POSIX the key must be owned by the current user with no group/other access (for example chmod 600); symlinks are refused. Keep that file outside version control. Do not store it in config or reuse a server release signing key.

`OTA_API_URL` must be HTTPS except for localhost development. `OTA_TOKEN` is read only from the environment, sent as a bearer header, and never written to config or printed. `OTA_TIMEOUT_MS` optionally sets the request timeout (100–120000 ms; default 10000).

## Configuration

`ota.config.json` is versioned and contains no private credentials:

```json
{
  "version": 1,
  "defaults": {
    "app": "app_pub_example",
    "platform": "ios",
    "environment": "staging",
    "channel": "preview"
  },
  "runtime": { "descriptor": "./runtime.json" },
  "release": {
    "directory": "./dist/ota",
    "publicKeys": {
      "release-key-2026-01": "-----BEGIN PUBLIC KEY-----\n<SPKI PEM body>\n-----END PUBLIC KEY-----"
    }
  }
}
```

`release.publicKeys` maps release `keyId` values to trusted Ed25519 SubjectPublicKeyInfo (SPKI) PEM keys. The CLI imports them through `@ota/security`; private keys, PKCS8 PEM and private `KeyObject`s are rejected. No private key is needed to inspect or validate a release. Keep the public key set aligned with the Control Plane's active/revoked release-key policy.

Unknown config fields, secret-like field names and private PEM values are rejected. Public key values must consist of a single valid Ed25519 SPKI PEM. See [`examples/ota.config.json`](./examples/ota.config.json).

`ota doctor` reports environment and runtime requirements. Missing command-specific settings are reported as checks; invalid config, unsupported runtime versions, malformed URLs and invalid descriptors return a non-zero exit code.

## NitroUI runtime descriptor

`ota runtime inspect <runtime.json>` validates the exact descriptor emitted by `@ota/nitroui-adapter`. The top-level contract is:

- `schemaVersion`;
- `application.id` and `application.bundleIdentifier`;
- `platform.os`, sorted `platform.architectures` and `platform.minimumOsVersion`;
- `nativeBuild.version`, `nativeBuild.build`, `nativeBuild.configurationSha256` and public `nativeBuild.signing` identity;
- `runtime.bundleFormat`, `runtime.nitroUI`, `runtime.reactVersion`, `runtime.nativeModules`, `runtime.hermes`, `runtime.build`, `runtime.assets` and `runtime.manifest`;
- `fingerprint`.

The CLI reuses the NitroUI adapter's descriptor validator and recomputes the fingerprint with `@ota/security` `canonicalizeJson()` and `hashBytes()`. The fingerprint payload includes the native configuration digest and public signing identity, while descriptive native version/build values are excluded unless `nativeBuild.compatibilityRevision` is present. Duplicate JSON keys and values rejected by the shared RFC 8785 canonicalizer fail closed.

See [`examples/runtime.json`](./examples/runtime.json) for a valid descriptor generated from the NitroUI adapter fixture. The older CLI-only descriptor shape (`runtimeFingerprint`, top-level architecture and `runtime.versions`) is no longer accepted.

## Release directory and signature verification

`ota release validate <directory>` validates a protocol v1 signed `ReleaseManifest`. It requires:

- the exact manifest fields from `docs/protocol/v1.md`, including `releaseId`, application public ID/platform, runtime fingerprint/bundle format/framework ID, `createdAt`, source commit/build ID and `keyId`;
- a detached `signature` envelope with `algorithm: "Ed25519"`, a matching `keyId` and a 64-byte Base64URL signature;
- at least one artifact with a content-derived `artifactId`, SHA-256, positive size, content type and content-addressed `path` (`sha256/<first-two-hex>/<sha256>`);
- a trusted public key in `release.publicKeys`.

The signature covers the canonical manifest payload with the `signature` property omitted. The top-level `keyId` remains signed and must match the detached envelope. Unknown keys, private keys, malformed signatures and modified manifests are rejected. The CLI does not sign release manifests; the configured backend release signer does. Only runtime provenance signing happens locally.

Each artifact is resolved inside the release directory, opened with `O_NOFOLLOW`, checked with `fstat()` and streamed through `@ota/security` `hashStream()` using that same open file descriptor. The hashed byte count must match the descriptor size and the signed manifest size, and the digest must match the signed SHA-256. Artifact and manifest symlinks are rejected, including those resolving inside the release directory. The release directory must be controlled by the caller; do not allow another process to mutate its parent directories while verification is running.

This command validates local files only. Use the explicitly separate create, upload, finalize and channel publish commands for server mutations.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Usage or unsupported command |
| 3 | Invalid config or environment setting |
| 4 | Missing requirement |
| 5 | Missing/invalid Admin API credentials or forbidden request |
| 6 | Admin API error |
| 7 | Network timeout |
| 8 | Network error |
| 9 | Runtime or release validation failure |

JSON mode writes one stable `{ "ok", "command", "data" }` or `{ "ok", "command", "error" }` envelope to stdout. Human-readable errors go to stderr.
