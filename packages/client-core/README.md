# OTA client core

`@ota/client-core` defines the native `RuntimeAdapter` boundary and a pure reference state machine for selecting, staging, activating, confirming, and rolling back bundles.

The native implementation must provide:

- `describeRuntime()` and `capabilities()` from the embedded runtime descriptor.
- `verifyAndStageRelease()` that verifies the signed deployment and manifest, app/platform/runtime identity, artifact hash and size, and anti-replay sequence before storing an immutable staged bundle.
- `activateOnNextLaunch()` that atomically schedules the staged bundle without replacing the currently running bundle.
- `resolveBootBundle()` before Hermes evaluates JavaScript. It must persist the startup attempt before returning a pending bundle.
- `markReady()` after the first healthy application root is mounted.
- `rollbackToPrevious()` using the last known-good bundle or the embedded bundle.

The `SignedReleaseInput` fields are opaque on purpose. The shared `@ota/protocol` package owns the wire schemas and signature payloads; this package does not duplicate them.

## Boot lifecycle

1. The native host verifies and stages a release. `stageRelease()` rejects a runtime fingerprint mismatch and a second pending update.
2. `activateOnNextLaunch()` records a scheduled activation.
3. At the next process start, `resolveBootBundle()` marks the pending attempt as started and selects it.
4. After the app's first root is mounted, `markReady()` promotes the candidate to active and retains the previous known-good bundle.
5. If the process starts again while the pending attempt is still marked started, `resolveBootBundle()` selects the last known-good or embedded bundle and clears the pending attempt. `rollbackToPrevious()` models an explicit rollback after a successful activation.

These helpers are pure transitions and are covered by unit tests. They do not persist state or load a bundle. The native host must implement atomic durable writes, signature verification, safe file paths, process-death recovery, and platform-specific bootstrap hooks before the contract can be used in production.
