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

## Transactional local reference client

The separate `@ota/client-core/local` entrypoint implements the complete local update lifecycle for Bun/Node-compatible hosts and device-free integration tests. It deliberately does not import Node filesystem or SQLite APIs into the platform-neutral entrypoint. It uses `node:sqlite` and POSIX filesystem durability primitives.

```ts
import { LocalOtaClient } from '@ota/client-core/local'

const client = LocalOtaClient.open({
  directory: privateOtaDirectory,
  identity: {
    applicationPublicId, platform, environment, channel,
    runtimeFingerprint, bundleFormat, frameworkId, installationId,
  },
  embedded: embeddedBundle,
  publicKeys: trustedPublicKeys,
  // Return bytes or an async iterable of Uint8Array chunks.
  download: async (authorization, artifact) => downloadArtifact(authorization.url),
})

// The network response is an untrusted UpdateCheckResponse.
const staged = await client.verifyAndStageRelease(response)
if (staged) client.activateOnNextLaunch(staged.releaseId)

// On the next process launch, call exactly once before loading OTA code.
const selected = client.beginBoot()
// Load selected.bundle.bundlePath using the trusted host.
// Only after a healthy root is mounted:
if (selected.attemptId) {
  client.confirmStartup(selected.attemptId, selected.bundle.bundlePath)
}

// The host sends these events using its authenticated transport.
const events = client.readEvents(100)
// After successful acknowledgement from the server:
client.acknowledgeEvents(events.map(event => event.eventId))
client.close()
```

- `verifyAndStageRelease` validates the protocol schema, both signatures and key IDs, app/platform/channel/environment identity, exact runtime/framework/bundle format, deployment validity, policy, strictly increasing sequence and immutable release IDs. It downloads and verifies every artifact before committing the pending release and watermark together. A no-update response returns `null`. Downloads are injected; the default URL policy requires HTTPS, with explicit loopback HTTP opt-in for local testing. The transport must independently restrict trusted hosts and redirects.
- `activateOnNextLaunch(releaseId)` changes staged to scheduled without replacing the running release. `beginBoot()` (also `resolveBootBundle()`) revalidates signed metadata and all local artifacts and atomically records a unique attempt before returning a pending selection. If a subsequent process finds an unconfirmed attempt it returns the last healthy bundle or embedded fallback. Boot never downloads.
- `confirmStartup(attemptId, loadedBundlePath?)` (also `markReady`) requires the current attempt, revalidates the candidate and retains the previous healthy bundle. The native host must confirm the actual loaded bundle after startup succeeds. `rollbackToPrevious(reason, attemptId?)` cancels an unfinished candidate or rolls back a confirmed release; a started candidate's non-manual rollback requires its attempt ID. Local rollback never lowers the sequence watermark. A server-authorized rollback must arrive as a new, higher-sequence signed deployment.
- `highestAcceptedSequence` exposes the persisted watermark for diagnostics. The database is bound to the installation/app/platform/environment/channel. Changing the native runtime fingerprint clears incompatible bundle pointers but preserves the watermark. An old client instance can no longer mutate the state.
- `readEvents(limit)` and `acknowledgeEvents(ids)` expose a durable, bounded outbox (10,000 retained events; batches of at most 100). Acknowledgement is explicit. Event IDs persist across process restarts. Signed URLs and private keys are not stored.

### Storage and trust boundary

The host must supply an owner-controlled private directory (mode `0700`) under an existing trusted parent, with enough available storage. Verified artifacts are addressed by their lowercase SHA-256 digest and stored read-only under `artifacts/`. A temporary file is written, bounded, hashed, fsynced, and published using a create-only hard link; the directory is fsynced before SQLite can reference it. The SQLite rollback journal uses synchronous EXTRA mode. State, sequence, release identity and lifecycle events are changed in a single transaction. Abandoned temporary downloads from dead processes are cleaned on reopen; published but unreferenced blobs are retained. There is no blob retention/garbage-collection policy yet. A marker prevents silently recreating a missing initialized database and resetting its replay watermark.

The client assumes the OS protects the private directory from other processes/users not trusted by the host. It is not a defense against a compromised OS, replacement of the entire storage directory, or a privileged process mutating files after validation. The embedded bundle and trusted public keys are supplied by the host. The host must retain its embedded fallback if opening storage fails. Already accepted confirmed releases remain bootable offline after deployment expiry, subject to signature, runtime and artifact verification; expired unconfirmed releases are not booted.

The local client does not execute Hermes, implement native bridge hooks, attest a device, fetch a keyset, or send telemetry itself. Those operations remain the host/transport responsibility. Tests exercise the filesystem and SQLite, including child-process SIGKILL during download and after durable boot selection. They do not prove power-loss behavior on every filesystem or native mobile integration.
