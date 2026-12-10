# NitroUI 0.3.0 native OTA hooks

This package carries a version-pinned patch for `nitro-ui-runtime@0.3.0`. It adds the smallest host-level extension points needed to select a verified app-private OTA bundle while leaving NitroUI responsible for its existing runtime, session, renderer, Android host, and lifecycle.

The patch is based on the exact installed `nitro-ui-runtime@0.3.0` sources used by JuridictoNative on 10 December 2026. The three patched upstream files are pinned by SHA-256 in `nitro-ui-runtime-0.3.0.sources.json`; the test suite checks those hashes before applying the patch to a temporary copy. A different package version or changed source must be re-audited and receive a new patch file.

## Patch contents

`patches/nitro-ui-runtime@0.3.0.patch` adds:

- **iOS resolver:** `NitroUIAppDelegate.bundleResolver` accepts a `NitroBundleResolver`. It receives the app-private `Application Support/NitroUI/OTA` directory and may return a candidate URL. NitroUI accepts only an existing regular file whose canonical path remains below that directory and below Application Support, then passes the canonical URL to Hermes.
- **iOS confirmation:** `NitroUISceneDelegate.mountRoot(in:)` calls `didMountFirstRoot()` after `registerRoot` has created the first window and `makeKeyAndVisible()` has run. The resolver receives the bundle URL that actually booted. A thrown mount error invokes `didRejectBundle` before the original fatal error. The callback is once per runtime, and OTA selection is release-only.
- **Android resolver:** `NitroActivity` adds `protected open fun resolveBundleFile(): File`. The default remains the embedded asset in `filesDir`; an app can return a file below `filesDir/ota`. NitroUI checks canonical paths, regular-file status, app-private containment, and the exact embedded fallback path, then evaluates the canonical file path.
- **Android confirmation:** `protected open fun onBundleReady(bundleFile: File)` runs after the selected bundle has created a window and `makeKeyAndVisible()` has run. `onBundleRejected(bundleFile)` records a rejected path, evaluation failure or thrown root/window startup failure. Android embedded extraction uses a temporary file and atomic replacement rather than truncating a previously selected file.
- **Fallback:** resolver exceptions, missing or unsafe candidates, and OTA evaluation failures select the embedded bundle. On Android and iOS, a failed OTA evaluation gets a fresh JS runtime before the embedded bundle is evaluated. If the embedded bundle also fails, startup fails as it did before.

The patch also adds concrete `NitroOTABootStore` and `NitroOTABootResolver` implementations in Swift and Java. NitroUI still owns `JSRuntime`, `NitroSession`, `AndroidHost`, renderer and runtime activation/deactivation. The new store handles the native boot journal; it does not download releases, verify signed manifests or deployment envelopes, provide platform attestation, or implement the event outbox. Those are integration requirements, not capabilities supplied by this patch.

## Apply to a Bun application

Copy the patch into the application repository's patch directory:

```sh
mkdir -p patches
cp packages/nitroui-native-patch/patches/nitro-ui-runtime@0.3.0.patch \
  patches/nitro-ui-runtime@0.3.0.patch
```

Merge the following entry into the application's existing `patchedDependencies` object in `package.json` (keep any existing entries):

```json
{
  "patchedDependencies": {
    "nitro-ui-runtime@0.3.0": "patches/nitro-ui-runtime@0.3.0.patch"
  }
}
```

Then run `bun install` in that application so Bun applies the patch and records it in the lockfile. The patch file is compatible with Bun's standard unified-diff patch format. This package does not edit the consuming app or its dependencies automatically.

## Native integration contract

Use the concrete native store/resolver, retained once for the app process. It is the authority for native boot selection; do not run an independent JavaScript boot state machine against the same release lifecycle. The logical states correspond to the client-core contract (`staged`, `scheduled`, `started`, confirmed `active` and `previous`), with an opaque UUID for each pending attempt. Native persistence is platform-specific and is not the TypeScript `LocalOtaClient` on-disk format.

### iOS

In the application delegate, initialize the native store before invoking the superclass launch implementation. Pass the runtime fingerprint embedded at native build time, not a fingerprint supplied by an update response. Handle construction errors by keeping the embedded bundle as the default.

```swift
// In the native application delegate; initialize once and retain the store.
let store = try NitroOTABootStore.openAppPrivate(runtimeFingerprint: embeddedFingerprint)
NitroUIAppDelegate.bundleResolver = NitroOTABootResolver(store: store)
```

The resolver consults the journal only in release builds with no development loader. The app-private root is `Application Support/NitroUI/OTA`. The fixed root components are checked for symlinks. The native resolver calls `markReady` only after the actual selected file creates the first visible root; it records rejection before the embedded fallback is evaluated, or before a thrown root mount failure terminates the process.

### Android

Retain one native store in the `Application` instance, initialized with the embedded fingerprint. If initialization fails, leave the default embedded boot path in place. Bind the resolver to each Activity that can start a NitroUI runtime (the following assumes a successfully initialized `store`):

```kotlin
// Application startup:
val store = NitroOTABootStore.openAppPrivate(filesDir, embeddedFingerprint)

// In the NitroActivity subclass, with store obtained from Application:
private val otaResolver by lazy { NitroOTABootResolver(filesDir, store) }
override fun resolveBundleFile(): File =
  otaResolver.resolveBundleFile() ?: super.resolveBundleFile()
override fun onBundleReady(bundleFile: File) = otaResolver.onBundleReady(bundleFile)
override fun onBundleRejected(bundleFile: File) = otaResolver.onBundleRejected(bundleFile)
```

Android release startup uses `filesDir/ota` and retains the original lifecycle and memory-pressure behavior. The journal uses Java NIO filesystem operations; verify the target Android API level/filesystem supports atomic replacement, file locking and directory sync before shipping. The platform-specific code deliberately fails closed on I/O errors.

### Trusted staging boundary

The native caller must verify **both the signed release manifest and the deployment authorization**, using trusted public keys and the embedded native identity (application, platform, channel/environment, runtime fingerprint, bundle format, framework ID, deployment validity and applicable rollout/anti-replay rules). This patch does not implement those signature/policy checks. Do not expose `stageVerifiedRelease`, journal writes, arbitrary artifact publication or health confirmation as untrusted JavaScript-callable methods. A TypeScript verification result is not a substitute for a trusted native verifier if the JS runtime is not trusted.

Once authorization is established, publish the content atomically as a regular immutable file below the store root:

`releases/<64 lowercase hexadecimal SHA-256>/main.hbc`

Construct the native metadata using the verified release ID, embedded runtime fingerprint, artifact byte length and SHA-256 (prefix the protocol artifact's raw hex digest with `sha256:`). The store derives the only admissible bundle path; there is no caller-controlled filesystem path in the metadata. It checks the path, digest and size during staging, scheduling, selection and before promotion. Store state and artifacts must be writable only by the trusted native installer. Do not modify selected bundles in place or remove the active/previous/pending artifact. No artifact GC or network requests are performed by this patch.

```swift
let release = NitroOTARelease(releaseId: verifiedReleaseId,
                              runtimeFingerprint: embeddedFingerprint,
                              sha256: verifiedBundleDigest,
                              size: verifiedBundleSize)
let destination = try store.bundleURL(for: release)
// Publish the verified file atomically to destination before calling stage.
try store.stageVerifiedRelease(release)
try store.activateOnNextLaunch(releaseId: release.releaseId)
```

Java exposes the equivalent `NitroOTABootStore.Release`, `bundleFile(release)`, `stageVerifiedRelease(release)` and `activateOnNextLaunch(releaseId)`. Only a native host holding the returned selection can call `markReady`; the concrete resolvers bind the actual bundle path to the pending attempt. The worker-7 client contract can map the verified manifest metadata into these values. A future bridge must reconcile download/authorization/telemetry with this native boot authority; the TS and native journals must not independently activate a release.

## Transaction and recovery behavior

| Operation | Durable outcome |
|---|---|
| Stage | Save one verified pending release as `staged`; current boot unchanged. |
| Activate | Change the pending phase to `scheduled`; reload in the same process does not consume it. |
| Begin boot | Acquire the process boot-owner lease, validate content, commit `started` plus a fresh attempt UUID **before** returning the pending path. Repeated calls revalidate the selected file and journal; they do not start a new attempt. |
| Confirm | Require the current selection, actual evaluated path and matching persisted UUID; promote pending to active and retain the previous known-good release. |
| Interrupted pending boot | The next boot owner rejects the interrupted release and selects the confirmed active release, or embedded. A competing live process cannot recover another process's pending attempt. |
| Reject | Persist rejection before the embedded fallback. A failed pending candidate leaves the confirmed active unchanged; failure of active demotes it to previous. |
| Rollback | Discard and reject pending if present; otherwise demote active to previous, or embedded. An already-running runtime is not hot-swapped, and a subsequent reload will not re-evaluate a revoked selection. |

Every journal transaction takes a separate file lock, writes a new file, synchronizes it, atomically replaces the journal, then synchronizes the parent directory. A malformed journal or uncertain I/O result fails closed rather than silently treating arbitrary data as an active release. A journal for another runtime fingerprint is reset to embedded. The native stores retain a bounded set of rejected release IDs (no new staging after 256 rejected IDs for that runtime; recovery may add the remaining in-flight releases). A new native fingerprint resets the journal. Native state migration and operator repair of a corrupt/exhausted journal are not automated.

The patch performs same-process embedded fallback for thrown evaluation errors, using a fresh JS runtime. A thrown root/window mount failure is recorded and the original fatal behavior retained; restoring the renderer after partial native mount is not attempted. A crash of a pending boot before confirmation is recovered on the next launch. A later uncatchable crash of a previously confirmed active bundle is not automatically distinguished from ordinary process death; this needs an additional per-boot watchdog/health policy. The current health criterion is the first visible native window, not first rendered frame, post-start application readiness, or stability over time.

The guards prevent path traversal, redirected OTA roots, symlink escapes, and non-regular bundle paths. NitroUI 0.3.0 opens a pathname, not the verified file descriptor, so there is a residual TOCTOU window between local verification and evaluation. Private immutable publication and lack of untrusted write access are mandatory. The native journal is not a cryptographic authorization database: an actor able to replace journal and artifact could otherwise supply matching metadata. Signed-manifest persistence/reverification, trusted native download/verification and platform attestation are required for the complete production security boundary. Static native image/font imports remain part of the native binary and its fingerprint.

## Verification

Run the integration checks against the installed package directory:

```sh
NITRO_UI_RUNTIME_ROOT="/path/to/node_modules/.bun/nitro-ui-runtime@0.3.0/node_modules/nitro-ui-runtime" \
  bun test packages/nitroui-native-patch/test
```

The tests verify exact source hashes and package version, apply the patch to a temporary copy and parse the Swift host sources. They compile and execute the actual Swift and Java boot stores and resolvers when the corresponding host toolchain is present, using independent processes, a real process kill before confirmation, competing boot owners, stale confirmation, active/previous rollback, tampered content, symlinks, runtime changes and corrupt journals. The older path-guard tests also exercise path containment; without a JDK their Java branch is only a Bun model, not a Java execution. No test writes to the installed NitroUI package.

Host Swift/CryptoKit and JDK tests do not validate UIKit/Android lifecycle behavior, Hermes evaluation, iOS device file protection, Android filesystem/provider support, full Xcode/Gradle builds, attestation, or physical devices. Run release builds and device-level cold-start/reload/crash/fallback tests before claiming production readiness.
