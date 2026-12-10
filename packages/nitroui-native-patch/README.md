# NitroUI 0.3.0 native OTA hooks

This package carries a version-pinned patch for `nitro-ui-runtime@0.3.0`. It adds the smallest host-level extension points needed to select a verified app-private OTA bundle while leaving NitroUI responsible for its existing runtime, session, renderer, Android host, and lifecycle.

The patch is based on the exact installed `nitro-ui-runtime@0.3.0` sources used by JuridictoNative on 10 December 2026. The three patched upstream files are pinned by SHA-256 in `nitro-ui-runtime-0.3.0.sources.json`; the test suite checks those hashes before applying the patch to a temporary copy. A different package version or changed source must be re-audited and receive a new patch file.

## Patch contents

`patches/nitro-ui-runtime@0.3.0.patch` adds:

- **iOS resolver:** `NitroUIAppDelegate.bundleResolver` accepts a `NitroBundleResolver`. It receives the app-private `Application Support/NitroUI/OTA` directory and may return a candidate URL. NitroUI accepts only an existing regular file whose canonical path remains below that directory and below Application Support, then passes the canonical URL to Hermes.
- **iOS confirmation:** `NitroUISceneDelegate.mountRoot(in:)` calls `didMountFirstRoot()` after `registerRoot` has created the first window and `makeKeyAndVisible()` has run. The resolver receives the bundle URL that actually booted. The callback is once per runtime.
- **Android resolver:** `NitroActivity` adds `protected open fun resolveBundleFile(): File`. The default remains the embedded asset in `filesDir`; an app can return a file below `filesDir/ota`. NitroUI checks canonical paths, regular-file status, app-private containment, and the exact embedded fallback path, then evaluates the canonical file path.
- **Android confirmation:** `protected open fun onBundleReady(bundleFile: File)` runs after the selected bundle has created a window and `makeKeyAndVisible()` has run.
- **Fallback:** resolver exceptions, missing or unsafe candidates, and OTA evaluation failures select the embedded bundle. On Android and iOS, a failed OTA evaluation gets a fresh JS runtime before the embedded bundle is evaluated. If the embedded bundle also fails, startup fails as it did before.

The patch does not change `JSRuntime.swift`, `JSRuntime.kt`, `NitroSession`, `AndroidHost`, renderer code, or `JSRuntime.setActive()`. It does not add a downloader, signature verifier, persistent activation store, crash journal, or rollback engine. The resolver must expose only an OTA file that has already passed the OTA client's signature, digest, size, and runtime-fingerprint checks.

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

### iOS

Set `NitroUIAppDelegate.bundleResolver` before calling the superclass launch implementation. The resolver's `resolveBundleURL(in:)` should return the currently activated `main.hbc` under the supplied directory, or `nil` when no verified OTA release is active.

Implement `didMountFirstRoot(bundleURL:)` as the native confirmation point. Persist `markReady` only when the URL identifies the pending OTA release. If NitroUI reports the embedded bundle, the OTA attempt did not boot; mark it failed or leave its pending marker for rollback on the next launch. A process death before this callback must leave the pending attempt unconfirmed so the next launch can roll it back.

The resolver is consulted only when `NitroUIAppDelegate.devLoader` is `nil`. Development-server startup remains unchanged.

### Android

Override `resolveBundleFile()` in the app's `NitroActivity` subclass and return the activated file below `filesDir/ota`, for example `filesDir.resolve("ota/current/main.hbc")`. NitroUI rejects a candidate outside that app-private directory and falls back to the embedded asset.

Override `onBundleReady(bundleFile)` and persist `markReady` only when `bundleFile` identifies the pending OTA release. If the callback receives the embedded asset, the OTA attempt failed or was rejected; mark it failed or leave it pending for rollback. A process death before this callback must leave the pending attempt unconfirmed.

The callback runs after `HybridApplication.createWindow()` and `window.makeKeyAndVisible()`. NitroUI continues to own `NitroSession`, runtime activation/deactivation, `AndroidHost`, Activity recreation, and memory-pressure handling.

## Required boot sequence

1. The native app embeds the runtime descriptor produced by `@ota/nitroui-adapter`.
2. The OTA client downloads the release, verifies its signature and artifact digest/size, checks the complete runtime fingerprint, and stages the bundle inside the app-private OTA directory.
3. The client atomically activates the staged release and persists a pending-attempt marker.
4. The native resolver returns the activated bundle. NitroUI enforces the path boundary, evaluates it, and mounts the first root.
5. The native confirmation callback persists `markReady` only after the first root is visible. If the process dies before confirmation, the next launch rolls back the pending attempt.
6. If resolution or evaluation fails, NitroUI boots the embedded bundle. The callback identifies that fallback so the OTA client can fail or roll back the pending attempt.

The path guards prevent traversal, sibling-prefix tricks, symlink escapes, non-regular files, and arbitrary files elsewhere in the app sandbox. The check resolves canonical paths immediately before evaluation; the NitroUI 0.3.0 runtime API accepts a path rather than an already-open file descriptor, so a same-process writer could theoretically replace a file between validation and open. The OTA installer must therefore publish immutable, fully verified files atomically and never modify an activated bundle in place. The guards do not prove bundle authenticity: cryptographic verification and atomic staging remain the OTA client's responsibility. Static native image/font imports also remain part of the native binary and its runtime fingerprint.

## Verification

Run the integration checks against the installed package directory:

```sh
NITRO_UI_RUNTIME_ROOT="/path/to/node_modules/.bun/nitro-ui-runtime@0.3.0/node_modules/nitro-ui-runtime" \
  bun test packages/nitroui-native-patch/test
```

The tests verify the exact source hashes and package version, apply the patch to a temporary copy, parse the patched Swift host sources, compile the actual Swift path guard, and exercise valid OTA paths, embedded fallback, traversal, sibling-prefix, app-private-but-not-OTA, symlink, redirected-root, FIFO, and directory cases. When a JDK is available they also compile and execute the actual Java guard; without one they statically verify its canonical-path checks and exercise the same cases with the Bun path model. They never write to the installed package.

This validates patch applicability and path containment. A full NitroUI iOS/Android build, release startup, OTA activation/rollback, and physical-device test are still required before treating OTA loading as production-operational.
