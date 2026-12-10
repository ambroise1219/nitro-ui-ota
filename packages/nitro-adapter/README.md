# NitroUI release adapter

This package builds app-only Hermes bytecode against the same Static Hermes framework as a NitroUI native build. It also produces the runtime descriptor that the native binary must embed and that OTA builds must match.

The adapter currently supports the audited NitroUI `0.3.0` toolchain only: `nitro-ui-cli@0.3.0`, `nitro-ui-bundler@0.3.0`, `nitro-hermes@0.3.0`, Hermes `260318099.0.0`, HBC version `100`, and the reported SHermes version `Static Hermes JS Compiler v0.0`. Unknown versions or HBC guard formats are rejected.

## Build modes

Run this package under Bun from the NitroUI application's dependency context. The bundler is resolved through the installed `nitro-ui-cli` package because NitroUI 0.3.0 installs it as a transitive dependency.
Keep `outputDirectory` outside `ios/` and `android/`; the adapter enforces this so generated artifacts cannot feed back into the native project fingerprint.

Generate the descriptor during the native build and use the returned framework source/assets as native build inputs:

```ts
import { buildNitroBundle } from '@ota/nitroui-adapter'

const native = await buildNitroBundle({
  projectRoot: process.cwd(),
  outputDirectory: '.ota/native/ios',
  mode: 'native',
  runtime: {
    applicationId: '01234567-89ab-4def-8123-456789abcdef',
    bundleIdentifier: 'com.example.app',
    platform: 'ios',
    architectures: ['arm64'],
    minimumOsVersion: '16.0',
    signing: {
      profile: 'production',
      teamId: 'ABCDE12345',
      applicationIdentifierPrefix: 'ABCDE12345.',
    },
    nativeBuild: { version: '1.0.0', build: '12' },
  },
})

// Compile native.nativeFrameworkSourcePath into the app's Static Hermes framework.
// Embed native.runtimePath and native.fingerprintPath in the native application.
```

Native mode emits:

- `main.hbc`: the application-only Hermes bytecode.
- `NitroUIFramework.c`: the generated Static Hermes framework source for the native build.
- `native-assets/`: the native image/font resources produced by NitroUI's asset resolver.
- `runtime.json` and `runtime.fingerprint`: deterministic runtime identity sidecars.

For an OTA release, point the adapter at the descriptor embedded in the target native binary:

```ts
const ota = await buildNitroBundle({
  projectRoot: process.cwd(),
  outputDirectory: '.ota/releases/ios',
  mode: 'ota',
  targetRuntimePath: 'ios/App.app/runtime.json',
  runtime: {
    applicationId: '01234567-89ab-4def-8123-456789abcdef',
    bundleIdentifier: 'com.example.app',
    platform: 'ios',
    architectures: ['arm64'],
    minimumOsVersion: '16.0',
  },
})
```

OTA mode emits exactly `main.hbc`, `runtime.json`, and `runtime.fingerprint`. It generates the framework source and native assets in a temporary directory to prove compatibility, compares the resulting descriptor with the target native descriptor, then discards those native build inputs. A mismatch in app identity, platform, architecture, minimum OS, NitroUI/React/native modules, framework ID, Hermes compiler/HBC, flags, lockfile, patches, native assets, asset resolver, or manifest schema rejects the build.

### Atomic artifact publication

Each build stages the complete artifact set in a unique sibling generation directory named `.ota-<output basename>-generation-XXXXXX`. The adapter writes and validates every file, synchronizes files and directories, then atomically renames a relative directory symlink into `outputDirectory`. Native mode publishes all five entries together; OTA mode publishes only its three files. Existing readers of the old generation are not disrupted, and concurrent successful writers publish complete generations (last switch wins).

The returned `bundlePath`, `runtimePath`, `fingerprintPath` and native paths point directly into the immutable generation, not the mutable output alias. Existing callers using `outputDirectory/main.hbc` still work; readers of multiple artifacts must pin the generation once (e.g. `realpath(outputDirectory)`) or use the returned paths to avoid crossing a concurrent switch. Never modify a published generation. Previous generations are deliberately retained; remove unreferenced generations only when no reader/build can still use them. A failed write or validation before the switch leaves the previous alias intact. Crash before the switch may leave an orphan generation or temporary switch directory; clean these offline. If a durability sync fails after the switch, the complete new generation may already be visible and is retained; inspect the alias before retrying.

A new or empty output directory is supported. An old non-empty real directory or unmanaged symlink is rejected rather than replacing it non-atomically: select a fresh output path or migrate it offline. Atomic switching and directory fsync require local POSIX rename/symlink semantics; Windows and filesystems without these guarantees are unsupported. Generations are private to the build user by default and immutable by adapter contract, not an OS security boundary against that user. Use a trusted output parent, and do not allow another process to rename or modify its contents except cooperating publishers.

The native version/build are included as descriptive metadata. They are excluded from the compatibility fingerprint unless `nativeBuild.compatibilityRevision` is explicitly supplied for a native change that is not represented by another field. The computed `nativeBuild.configurationSha256` and public signing identity are compatibility inputs and are always fingerprinted.

The native project digest includes selected source and build files such as Swift/Objective-C, Xcode project settings, entitlements, `Info.plist`, Podfile/lockfile, Kotlin/Java/C++, Gradle scripts/properties, version catalogs, CMake, manifests, and ProGuard rules. It excludes generated build output, Pods, DerivedData, `.gradle`, `.build`, `xcuserdata`, `local.properties`, local signing files, service-account config files, and signing/password/token values in selected property/build settings. File paths are relative to the platform directory and sorted deterministically. Native module discovery reads `.nitro/<platform>/packages.json`; if NitroUI has generated only the other platform's inventory, the adapter uses that shared generated inventory and fingerprints every listed module source tree.

Signing metadata contains public identifiers only; private keys, keystore files, passwords, provisioning profiles, and service-account secrets are never included. iOS Team ID is read from `DEVELOPMENT_TEAM` when it is unambiguous; production builds require a Team ID and application identifier prefix. Android package name defaults to the native bundle identifier (override it for product flavors). Android signing certificate SHA-256 cannot be proven safely from Gradle configuration alone, so production builds require `runtime.signing.certificateSha256` explicitly from the public signing certificate. Development/debug builds may omit it; their descriptor then does not bind OTA releases to a particular debug certificate.

For an Android production build, pass `signing: { profile: 'production', packageName: 'com.example.app', certificateSha256: 'sha256:<64 lowercase hex>' }`. The certificate digest is public certificate metadata; do not pass a keystore path, password, private key, or provisioning file.

## Fingerprint inputs

`runtime.json` covers:

- Internal registered OTA application UUID, native bundle identifier, platform, architecture set, and minimum OS/API.
- Native project source/build configuration digest and public signing identity (iOS Team ID/application identifier prefix or Android package name/certificate SHA-256).
- NitroUI CLI, bundler, core, runtime, renderer, navigation, layout, layout provider, networking, and Nitro Hermes package versions; React version.
- Every module in `.nitro/<platform>/packages.json`, including module/package name, version, and a SHA-256 digest of its source tree.
- Static Hermes framework ID, generated framework C digest, Hermes compiler version/binary digest/HBC version/flags, and SHermes version/binary digest/flags.
- Bun version, lockfile digest, sorted patch-file digests, bundler plugin order, and React Compiler setting.
- Native asset tree digest, asset resolver version, bundle format, and manifest schema version.

The descriptor uses strict JSON canonicalization compatible with RFC 8785 for JSON values. Unsupported values, accessors, cycles, sparse arrays, non-finite numbers, and lone Unicode surrogates are rejected. Project-owned fingerprint inputs are read through no-follow file handles, with containment and device/inode/size/mtime/ctime checks at enumeration, before opening, after opening, after reading, and again at the end of each tree fingerprint. Directory traversal similarly checks the directory handle and its path before/after enumeration. Paths escaping the application root and non-ignored child symlinks fail closed; ignored generated directories are not traversed. The initial project root and explicitly resolved module/toolchain roots are canonicalized first.

**Portable limits:** Node/Bun do not expose portable descriptor-relative `openat`/`openat2`, directory enumeration by file descriptor, or execution by file descriptor. Path rechecks and inode comparison close the ordinary enumerate/replace/read race, but cannot prove a filesystem-wide atomic snapshot against a hostile same-UID writer, a swap-and-restore between checks, hard-link aliases, mount changes, or changes while external compilers run. Use an exclusively controlled checkout/dependency tree and private temporary/output directories on a local POSIX filesystem. Do not run builds against concurrently edited or untrusted source trees. For stronger isolation, build from an immutable snapshot/container and use OS-specific descriptor-relative traversal. The installed NitroUI/Hermes toolchain is trusted; the adapter checks the compiler and bytecode inputs before/after inspection.

## How the framework ID is proven

NitroUI 0.3.0 exports `bundleStaticFramework(entry, file, frameworkSource, assetsDirectory, platform = 'ios', reactCompiler?)` from `nitro-ui-bundler/release` (`src/release.ts:16-20`). The function returns no framework ID. Its `splitStaticFramework()` implementation hashes the generated `frameworkCode` JavaScript string with SHA-256 and injects that ID into the app bundle's startup guard (`src/staticFramework.ts:87-107`). The `frameworkSource` output is compiled C, so hashing that file cannot reproduce the framework ID.

The adapter therefore uses the installed Hermes disassembler to identify the `LoadConstString` checked by the guard's `JStrictNotEqual`, then resolves its truncated disassembly prefix to exactly one 64-character SHA-256 value in the HBC file. It also verifies the HBC magic/header version and cross-checks the compiler-reported HBC version. This parser is pinned to the audited NitroUI/Hermes versions and fails closed if the guard or disassembler format changes. The generated C source digest is recorded separately.

## Native runtime integration status

The build adapter and descriptor generation are exercised against the installed NitroUI 0.3.0 package for iOS and Android, including an OTA-only build against a native descriptor. This demonstrates bundle compatibility, not execution on a mobile device.

The upstream version has no production OTA resolver. The separate [version-pinned native patch](../nitroui-native-patch/README.md) adds resolver and startup/rejection callbacks, signed staging, a durable boot journal and embedded fallback. Host Swift and Java tests verify this implementation. The [reference transactional client](../client-core/README.md) exercises the full HTTP/download/activation lifecycle on a host; it is not a mobile bridge. An actual native download/transport/attestation/event adapter and device-level acceptance remain required. See the patch README for its restricted signed-payload grammar, rollout constraints and platform limitations.

Static imports of images and fonts remain native resources; changing them changes the asset digest and rejects OTA compatibility. This adapter does not deliver an external asset registry. Store-policy classification applies to every update.

## Node-compatible runtime descriptor API

The root export remains the Bun build-adapter API. For a Node.js control-plane process that only needs schema validation and fingerprinting, build the standalone entrypoint:

```sh
bun run --filter @ota/nitroui-adapter build
```

```ts
import { validateRuntimeDescriptor, runtimeFingerprintPayload } from '@ota/nitroui-adapter/runtime-descriptor'
```

The subpath exposes TypeScript source to Bun/types and a bundled ESM file to Node; it does not import the NitroUI build toolchain.
