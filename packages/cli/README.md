# @ota/cli

The OTA CLI provides local runtime/release validation and commands for the Admin API workflows currently implemented by the Control Plane. It runs on Node.js 22+ and Bun 1.4.5+.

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

`apps create` accepts a JSON request matching the current Control Plane schema. It requires a project UUID, name, slug and at least one platform. iOS requires a Team ID and App Attest environment. Android requires the public signing certificate SHA-256 digest. See [`examples/application.json`](./examples/application.json). The CLI validates the specification before sending it; tenant and project authorization remain server-side.

### Workflows that remain unsupported

The Control Plane currently has no Admin API routes for release creation, artifact upload/finalization, release validation, channel listing, deployment publication, rollout changes, rollback or signing-key administration. Those CLI workflows remain explicitly unsupported.

Runtime registration has a route at `POST /api/v1/admin/applications/{applicationId}/runtimes`, but the server returns `503 RUNTIME_DESCRIPTOR_VERIFICATION_UNAVAILABLE` until a trusted `RuntimeDescriptorVerifier` is configured. Its registration envelope also requires a signed build descriptor. `runtime register` therefore remains unsupported; `runtime inspect` is local-only.

## Environment and authentication

Set Admin API credentials in the process environment or CI secret store:

```sh
export OTA_API_URL="https://ota.example.com"
export OTA_TOKEN="<short-lived-admin-token>"
ota apps list --json
```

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

Unknown config fields and secret-like field names are rejected. See [`examples/ota.config.json`](./examples/ota.config.json).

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

The signature covers the canonical manifest payload with the `signature` property omitted. The top-level `keyId` remains signed and must match the detached envelope. Unknown keys, private keys, malformed signatures and modified manifests are rejected. The CLI does not sign manifests.

Each artifact is resolved inside the release directory, opened with `O_NOFOLLOW`, checked with `fstat()` and streamed through `@ota/security` `hashStream()` using that same open file descriptor. The hashed byte count must match the descriptor size and the signed manifest size, and the digest must match the signed SHA-256. Symlinks resolving outside the release directory are rejected.

This command validates local files only. It does not create a release, upload artifacts or publish a deployment because those Admin API workflows are not implemented yet.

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
