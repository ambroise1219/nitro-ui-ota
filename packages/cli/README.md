# @ota/cli

The OTA CLI provides safe local diagnostics and read-only access to the versioned Admin API. It runs on Node.js 22+ and Bun 1.4.5+.

## Install and run

From this repository:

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
ota apps list
ota runtime inspect ./runtime.json
ota release validate ./dist/ota
```

All commands accept `--json`. Use `--config ./ota.config.json` to select a config file. `ota apps list` calls `GET /api/v1/admin/applications?limit=100` and reports the returned pagination cursor when another page is available.

The initial CLI intentionally supports read-only application listing and local validation. Release creation, signing, uploads, publication, deployments and rollback are not available until the Control Plane exposes a tested, safe interface.

## Environment

Set the Admin API credentials in the process environment or CI secret store:

```sh
export OTA_API_URL="https://ota.example.com"
export OTA_TOKEN="<short-lived-admin-token>"
ota apps list --json
```

`OTA_API_URL` must be HTTPS except for localhost development. `OTA_TOKEN` is read only from the environment, sent as a bearer header, and never written to config or printed. `OTA_TIMEOUT_MS` optionally sets the request timeout (100–120000 ms; default 10000).

## Configuration

`ota.config.json` is versioned and contains no secrets. Paths are resolved relative to the config file:

```json
{
  "version": 1,
  "defaults": {
    "app": "app_public_example",
    "platform": "ios",
    "environment": "staging",
    "channel": "preview"
  },
  "runtime": { "descriptor": "./runtime.json" },
  "release": { "directory": "./dist/ota" }
}
```

Unknown config fields and secret-like field names are rejected. See [`examples/ota.config.json`](./examples/ota.config.json).

`ota doctor` treats credentials and a runtime descriptor as command-specific requirements. Missing values are reported as checks; invalid config, unsupported runtime versions, malformed URLs and invalid descriptors return a non-zero exit code.

## Runtime descriptor v1

`runtime.json` contains `schemaVersion: 1`, a `runtime` object, optional native version/build metadata, and `runtimeFingerprint`. The `runtime` object includes the application ID, platform, architecture, minimum OS, build configuration, NitroUI/React/native module versions, Static Hermes Framework ID, Hermes compiler and bytecode identity, bundler/plugin/lockfile/patch hashes, asset resolver version and manifest format version. The CLI computes the fingerprint as SHA-256 over the RFC 8785 JSON Canonicalization Scheme (JCS) representation of `runtime`; duplicate object keys, lone UTF-16 surrogates and non-JSON values are rejected. Native version/build metadata is deliberately outside that hash.

The CLI validates the descriptor shape and rejects a fingerprint mismatch. The descriptor is a versioned CLI contract and should be emitted by the native build pipeline; this command does not infer missing native facts.

See [`examples/runtime.json`](./examples/runtime.json) for a complete descriptor whose fingerprint is already valid.

## Release directory

`ota release validate <directory>` reads `manifest.json` and validates the v1 `ReleaseManifest` fields plus each local artifact. Each artifact supplies `artifactId: "sha256:<digest>"`, `sha256`, `size`, `kind`, `contentType`, and a relative `file` path. For protocol manifests that use `path` for the local artifact path, `path` is accepted as an alias. Paths must remain inside the release directory, including after symlink resolution.

Every artifact's size and SHA-256 are checked. A detached `signature` field is reported as present but is not cryptographically verified by this command. Validation does not sign, upload or publish anything.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Usage error |
| 3 | Invalid config or environment setting |
| 4 | Missing requirement |
| 5 | Missing/invalid Admin API credentials or forbidden request |
| 6 | Admin API error |
| 7 | Network timeout |
| 8 | Network error |
| 9 | Runtime or release validation failure |

JSON mode writes one stable `{ "ok", "command", "data" }` or `{ "ok", "command", "error" }` envelope to stdout. Human-readable errors go to stderr.
