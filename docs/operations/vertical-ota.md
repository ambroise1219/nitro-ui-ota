# OTA vertical slice: operations and acceptance

The OTA engine is independent of Juridicto. The Juridicto Ops module is a separate server-side consumer, not an engine dependency.

## Repeatable local acceptance

```sh
bun install --frozen-lockfile
bun run --filter '*' --if-present typecheck
bun run --filter '*' --if-present build
PG_BIN=/path/to/postgresql-17/bin scripts/test-postgres-local.sh
```

The script creates a disposable PostgreSQL cluster with restricted roles and loopback-only networking. It never reuses a pre-existing database. Enable the optional actual NitroUI bundler and native host tests with absolute NITRO_UI_PROJECT_ROOT and NITRO_UI_RUNTIME_ROOT (installed NitroUI 0.3.0), JAVA_HOME pointing at JDK 17, and Swift/CryptoKit on macOS. The E2E test exercises the built CLI, HTTP server, signed provenance, immutable release signatures, real filesystem object storage, update checks, transactional reference client, adoption events and rollback. When the NitroUI project is available, it compiles and prepares real HBC. Test app signing identities and decoded Google verdicts are synthetic; the actual provider verifier runs. Hermes execution on mobile is not tested.

## Runtime configuration

| Setting | Meaning |
|---|---|
| DATABASE_URL / CLIENT_DATABASE_URL / ATTESTATION_DATABASE_URL | Restricted separate PostgreSQL runtime roles |
| MIGRATOR_DATABASE_URL / TOKEN_ADMIN_DATABASE_URL | Separate migration/provisioning roles; not service credentials |
| OTA_RUNTIME_TRUST_FILE | Absolute JSON file mapping internal app UUID to key ID to Ed25519 SPKI public PEM |
| OTA_RELEASE_SIGNING_KEY_ID / OTA_RELEASE_SIGNING_KEY_FILE | Active Ed25519 release signing key, private PKCS8 in protected absolute file |
| OTA_ARTIFACT_STORE | filesystem for local tests, or s3 |
| OTA_ARTIFACT_DIRECTORY | Private filesystem store root |
| S3_REGION / S3_BUCKET / S3_ENDPOINT / S3_FORCE_PATH_STYLE | Private object storage settings |
| S3_ACCESS_KEY_ID / S3_SECRET_ACCESS_KEY / S3_SESSION_TOKEN | Optional credentials; otherwise AWS credential chain |
| OTA_PUBLIC_ORIGIN | HTTPS origin; loopback HTTP only outside production |
| OTA_DOWNLOAD_HMAC_KEY_FILE | Protected absolute file containing canonical Base64URL of exactly 32 random bytes |
| OTA_GOOGLE_PLAY_INTEGRITY_ENABLED | true enables Google decoder using ADC |
| GOOGLE_APPLICATION_CREDENTIALS | Operator-managed ADC file if necessary |

Provision an organization with the migrator, a scoped token with the token-admin role, then a project and app through the Admin API. Register build provenance public keys under the returned internal app UUID; configuration is loaded at startup. Keep CI provenance signing keys, release signing keys and HMAC capability keys separate. Use private directories and chmod 600 for secrets. Never log capability URL query strings at the reverse proxy. Keep old verification keys for previously signed manifests.

Run migrations before starting the built server. Check /healthz, /readyz and /openapi.json; readiness checks the database, not live provider or S3 connectivity. Public-store distribution requires an externally supplied policy evaluator; no policy evaluator is configured by default. Never enable the local attestation bypass in production.

## Release and recovery

Follow the [CLI guide](../../packages/cli/README.md) for exact commands, the [HTTP API v1 reference](../protocol/api-v1.md) for routes and errors, and the [recovery guide](recovery.md) for incident and device/S3 acceptance procedures. Register the runtime descriptor emitted by the native build; do not guess the fingerprint. Use immutable pinned generations, and trust the publisher/compiler to generate compatible bytecode. The server checks registered runtime identity, artifact SHA-256 and size; it does not independently prove the HBC ABI.

Start with internal distribution. Pause prevents new deliveries but does not revoke existing short-lived download capabilities or already staged releases. Rollback creates a higher sequence targeting a distinct previously confirmed release of the same runtime. Local crash fallback is independent of server rollback. Read channel history after any ambiguous mutation timeout; generic mutation idempotency is not implemented.

Back up the database, trust configuration and object store together. Interrupted uploads can leave unreferenced immutable objects; there is no automatic garbage collection or retention policy yet. Channel metrics count distinct installations per event type, not an adoption percentage or proof of health. Lists are capped at 100. Keep a history of signing keys and deployments.

## Gates not yet validated

- Real App Attest enrollment and assertions, Play Integrity Standard OAuth decode with real device credentials, device verdict policies and Apple receipt fraud assessment.
- Native application bridge/transport, device attestation acquisition, device event reporting, actual Xcode/Gradle mobile builds, installation and Hermes first-root health confirmation. Host Swift/Java tests and Node/Bun SQLite reference tests do not prove physical-device behavior.
- Real S3/RustFS conditional writes, checksum behavior, concurrent puts, object immutability, IAM and failure tests. Docker daemon unavailable during local acceptance. Run these against an explicitly disposable private bucket before production.
- Independent security review, load/resource limits, keyset distribution/revocation automation, production policy evaluator, deployment configuration and restore drill.
