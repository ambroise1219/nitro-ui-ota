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

The patch also adds concrete `NitroOTABootStore` and `NitroOTABootResolver` implementations in Swift and Java. NitroUI still owns `JSRuntime`, `NitroSession`, `AndroidHost`, renderer and runtime activation/deactivation. The new store handles the native boot journal, and NitroOTAVerifier verifies both signed payloads before staging. The patch does not download releases, provide platform attestation, install a JavaScript bridge, or implement the event outbox.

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

In the application delegate, initialize the native store before invoking the superclass launch implementation. Construct the verifier from the runtime identity and trusted keys embedded at native build time, not from an update response. Handle construction errors by keeping the embedded bundle as the default.

```swift
// In the native application delegate; initialize once and retain the store.
let verifier = try NitroOTAVerifier(
  applicationPublicId: embeddedApplicationId, platform: "ios",
  environment: embeddedEnvironment, channel: embeddedChannel,
  runtimeFingerprint: embeddedFingerprint, bundleFormat: "hermes-hbc-v1",
  frameworkId: embeddedFrameworkId,
  releaseKeys: embeddedReleaseKeys, deploymentKeys: embeddedDeploymentKeys)
let store = try NitroOTABootStore.openAppPrivate(verifier: verifier)
NitroUIAppDelegate.bundleResolver = NitroOTABootResolver(store: store)
```

The resolver consults the journal only in release builds with no development loader. The app-private root is `Application Support/NitroUI/OTA`. The fixed root components are checked for symlinks. The native resolver calls `markReady` only after the actual selected file creates the first visible root; it records rejection before the embedded fallback is evaluated, or before a thrown root mount failure terminates the process.

### Android

Retain one native store in the `Application` instance, initialized with a verifier constructed from the embedded identity and keys. If initialization fails, leave the default embedded boot path in place. Bind the resolver to each Activity that can start a NitroUI runtime (the following assumes a successfully initialized `store`):

```kotlin
// Application startup:
val verifier = NitroOTAVerifier(
    embeddedApplicationId, "android", embeddedEnvironment, embeddedChannel,
    embeddedFingerprint, "hermes-hbc-v1", embeddedFrameworkId,
    embeddedReleaseKeys, embeddedDeploymentKeys)
val store = NitroOTABootStore.openAppPrivate(filesDir, verifier)

// In the NitroActivity subclass, with store obtained from Application:
private val otaResolver by lazy { NitroOTABootResolver(filesDir, store) }
override fun resolveBundleFile(): File =
  otaResolver.resolveBundleFile() ?: super.resolveBundleFile()
override fun onBundleReady(bundleFile: File) = otaResolver.onBundleReady(bundleFile)
override fun onBundleRejected(bundleFile: File) = otaResolver.onBundleRejected(bundleFile)
```

Android release startup uses `filesDir/ota` and retains the original lifecycle and memory-pressure behavior. The journal uses Java NIO filesystem operations; verify the target Android API level/filesystem supports atomic replacement, file locking and directory sync before shipping. The platform-specific code deliberately fails closed on I/O errors.

### Signed native staging boundary (protocol v1)

The only staging method is `stageSignedRelease`. It receives two detached Ed25519 signatures and the **exact signed payload bytes** for the release manifest and the deployment envelope (without their `signature` properties). The store verifies both signatures using role-specific pinned key maps in its immutable native verifier. It derives the release ID, digest and size exclusively from the authenticated bytes, validates all identity bindings (application public ID, platform, environment, channel, runtime fingerprint, framework ID and `hermes-hbc-v1` bundle format), checks deployment validity against the local clock, then rechecks the actual immutable file before committing staging and the high-water sequence together. There is no public unsigned staging API.

A server-authorized rollback is a **new deployment with a strictly higher signed sequence**, not a replay of the old deployment. A previously healthy release retained in the journal as `previous` may be staged again only when its signed-derived release ID, runtime fingerprint, artifact digest and size exactly match the retained metadata and the local artifact verifies. Both signatures, all native identity and policy bindings, and the same 100% rollout limit still apply. Staging does not immediately switch the running bundle: the current healthy release remains active until the rollback candidate passes a new one-shot boot and native confirmation. Rejected release IDs remain ineligible even under a newer signed deployment.

The journal permits a `pending`/`previous` alias only for the same exact metadata, never an alias involving `active`. On confirmation, the former active release becomes previous. On interrupted, rejected, tampered or manually canceled rollback, the candidate is rejected and removed from both pending and previous, so the last active release remains the fallback. If the active release itself fails while its exact previous release is merely staged for a signed rollback, ordinary local recovery may promote that healthy previous release and consume the redundant pending attempt; the accepted sequence is retained. This is local failure recovery, not unsigned server deployment authorization.

The transport/bridge should extract the detached signatures, reject an envelope algorithm other than `Ed25519`, and supply the canonical UTF-8 bytes produced by `@ota/security`'s `canonicalizeJson` for the two payload objects. This is a transport adapter contract, not a change to the network response or to the signed data. The native verifier verifies these bytes directly and never reserializes them. Its full-match grammar accepts a **restricted, unambiguous subset** of the protocol-v1 canonical JSON representation: lexically ordered exact field names, ASCII unescaped strings, safe positive decimal integers, UTC timestamps with zero or three fractional digits, and exactly one bundle artifact. It rejects duplicates, unknown fields, escaped strings, alternate encodings, multi-artifact manifests and unsupported schema versions even if signed. No general native RFC 8785 implementation or compatibility claim is made.

Only 100% unpaused rollouts are currently accepted. The server's private HMAC rollout salt is unavailable to this verifier, so partial-rollout installation eligibility cannot be independently reproduced. Unsafe OTA change classes (native, permission and SDK) are rejected. Public-store profiles require their signed policy approval ID/version and matching platform; distribution profile authorization and app-store compliance remain deployment policy responsibilities. Deployment validity is checked at staging, not continuously after acceptance; later revocation or key rotation of an already accepted bundle needs a separate policy. Incorrect native wall clock may prevent a valid deployment from staging.

Both key maps are supplied exclusively from trusted native configuration: key ID to **44-byte Ed25519 SubjectPublicKeyInfo (SPKI) DER**, not PEM text, a raw 32-byte key, or a private key. The exact DER prefix is `302a300506032b6570032100` followed by the 32-byte public key. Swift imports the raw suffix with CryptoKit; Java imports the full DER using `X509EncodedKeySpec`. Detached signatures are canonical unpadded Base64URL encoding of exactly 64 bytes. The algorithm is fixed to Ed25519, never negotiated or downgraded. Pin release and deployment signing keys to their intended roles; the key material must not be supplied by an untrusted JavaScript caller or an update response.

Android uses JCA `KeyFactory.getInstance("Ed25519")` and `Signature.getInstance("Ed25519")`. Android's [Signature API documentation](https://developer.android.com/reference/java/security/Signature) lists Ed25519 from API 33. This is not a device/provider compatibility test: both JCA services, SPKI import, and filesystem behavior must work on the target device. Each platform provider listing `KeyFactory.Ed25519` is used only if it passes an RFC 8032 self-test (accepts test vector 1, rejects a flipped bit): on Android 13+ the first listed provider is often AndroidKeyStore, which cannot import public keys, and Conscrypt has no Ed25519 KeyFactory, so in practice the verifier falls back to `NitroOTAVerifier.fallbackEngine` (for example BouncyCastle) on every Android version, after the same self-test. Initialization fails closed if no engine passes.
- **Same algorithm, never a downgrade.** It is the same algorithm and the same 44-byte SPKI keys, and it is only used when JCA has no Ed25519.
- **Supplied by the host.** The host sets it once, before constructing a verifier, to an Ed25519 implementation it bundles and audits (for example BouncyCastle's `Ed25519Signer`). Without one, initialization fails closed as before.
- **Tests.** Host tests check that, without a platform provider, a supplied engine verifies the signatures, while a rejecting engine or no engine refuses staging. Device behavior on API 26–32 must be validated by the integrator.

Before staging, publish the candidate atomically as a regular immutable file below the store root:

`releases/<64 lowercase hexadecimal SHA-256>/main.hbc`

The native installer owns this filesystem; never let the downloaded JS runtime modify the journal, pinned identity/keys, artifacts, or native health callbacks. Candidate metadata used to construct a download destination is not a staging authorization. The store derives the admissible path again from authenticated metadata and checks the actual bytes (digest, size, path) during stage, scheduling, selection and promotion. No artifact GC or network requests are performed here.

```swift
// releaseBytes and deploymentBytes are exact signed UTF-8 payload bytes.
try store.stageSignedRelease(
  release: NitroOTASignedPayload(bytes: releaseBytes, keyId: releaseKeyId, signature: releaseSignature),
  deployment: NitroOTASignedPayload(bytes: deploymentBytes, keyId: deploymentKeyId, signature: deploymentSignature))
try store.activateOnNextLaunch(releaseId: releaseId)
```

Java exposes `NitroOTAVerifier.SignedPayload(byte[], keyId, signature)` and `store.stageSignedRelease(release, deployment)`. Only a native host holding the returned boot selection can confirm startup; the concrete resolvers bind the actual bundle path to the pending attempt. A bridge must still transport the signed payload bytes, download/publish artifacts safely, integrate attestation and telemetry, and use the native journal as the only mobile boot authority. The TypeScript and native journals must not independently activate a release.

## Transaction and recovery behavior

| Operation | Durable outcome |
|---|---|
| Stage | Verify both signed payloads and the artifact, then atomically save one pending release and its strictly increasing sequence; current boot unchanged. |
| Activate | Change the pending phase to `scheduled`; reload in the same process does not consume it. |
| Begin boot | Acquire the process boot-owner lease, validate content, commit `started` plus a fresh attempt UUID **before** returning the pending path. Repeated calls revalidate the selected file and journal; they do not start a new attempt. |
| Confirm | Require the current selection, actual evaluated path and matching persisted UUID; promote pending to active and retain the previous known-good release. |
| Interrupted pending boot | The next boot owner rejects the interrupted release and selects the confirmed active release, or embedded. A competing live process cannot recover another process's pending attempt. |
| Reject | Persist rejection before the embedded fallback. A failed pending candidate leaves the confirmed active unchanged; failure of active demotes it to previous. |
| Rollback | Discard and reject pending if present; otherwise demote active to previous, or embedded. An already-running runtime is not hot-swapped, and a subsequent reload will not re-evaluate a revoked selection. |

Every journal transaction takes a separate file lock, writes a new file, synchronizes it, atomically replaces the journal, then synchronizes the parent directory. A malformed journal or uncertain I/O result fails closed rather than silently treating arbitrary data as an active release. The v2 journal binds its high-water sequence to application/platform/environment/channel. A new runtime fingerprint resets active/pending/previous and rejected IDs to embedded but **preserves the accepted deployment sequence** in the same scope. A different scope or legacy v1 journal is rejected, not silently reset or migrated; existing unsigned entries cannot become trusted. The filenames remain `boot-state-v1.json` / `boot-state-v1.txt` so a legacy journal cannot be bypassed by changing the filename. The native stores retain a bounded set of rejected release IDs (no new staging after 256 rejected IDs for that runtime; recovery may add remaining in-flight releases). Failed stage attempts do not consume sequence; successful staging does even if rollback or crash follows. App data deletion, restore of an older private journal, compromised native storage, or reinstallation are not protected by this local sequence mechanism; disable backup of this state and coordinate server-side replay protection as appropriate. Migration/repair of legacy, corrupt or exhausted journals is not automated.

The patch performs same-process embedded fallback for thrown evaluation errors, using a fresh JS runtime. A thrown root/window mount failure is recorded and the original fatal behavior retained; restoring the renderer after partial native mount is not attempted. A crash of a pending boot before confirmation is recovered on the next launch. A later uncatchable crash of a previously confirmed active bundle is not automatically distinguished from ordinary process death; this needs an additional per-boot watchdog/health policy. The current health criterion is the first visible native window, not first rendered frame, post-start application readiness, or stability over time.

The guards prevent path traversal, redirected OTA roots, symlink escapes, and non-regular bundle paths. NitroUI 0.3.0 opens a pathname, not the verified file descriptor, so there is a residual TOCTOU window between local verification and evaluation. Private immutable publication and lack of untrusted write access are mandatory. The native journal is not a cryptographic authorization database: an actor able to replace journal and artifact could otherwise supply matching metadata. The journal records authenticated derived metadata, not the original signed envelopes; at boot the store rechecks the file hash and size against the private journal, but it does not reverify signatures or defend against a compromised/rolled-back journal. Signed-envelope persistence/reverification, trusted native download and platform attestation remain necessary for stronger production guarantees. Static native image/font imports remain part of the native binary and its fingerprint.

## Verification

Run the integration checks against the installed package directory:

```sh
NITRO_UI_RUNTIME_ROOT="/path/to/node_modules/.bun/nitro-ui-runtime@0.3.0/node_modules/nitro-ui-runtime" \
  bun test packages/nitroui-native-patch/test
```

The tests verify exact source hashes and package version, apply the patch to a temporary copy and parse the Swift host sources. They compile and execute the actual Swift and Java boot stores and resolvers when the corresponding host toolchain is present, using independent processes, a real process kill before confirmation, competing boot owners, stale confirmation, active/previous rollback, tampered content, symlinks, runtime changes and corrupt journals. The staging fixtures generate independent ephemeral Ed25519 keys and sign actual payloads with `@ota/security`; the native tests exercise wrong signatures, key roles, SPKI, identity, lifetime, malformed signed bytes, failed staging and persisted sequence replay, including across native runtime upgrades. Install the repository workspace dependencies (including `canonicalize`) before running the suite. The older path-guard tests also exercise path containment; without a JDK their Java branch is only a Bun model, not a Java execution. No test writes to the installed NitroUI package.

Host Swift/CryptoKit and JDK tests do not validate UIKit/Android lifecycle behavior, Hermes evaluation, iOS device file protection, Android filesystem/provider support, full Xcode/Gradle builds, attestation, or physical devices. Run release builds and device-level cold-start/reload/crash/fallback tests before claiming production readiness.
