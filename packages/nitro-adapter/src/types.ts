import type {
  ASSET_RESOLVER_VERSION,
  HERMES_BUNDLE_FORMAT,
  MANIFEST_SCHEMA_VERSION,
  RUNTIME_DESCRIPTOR_SCHEMA_VERSION,
} from './constants.js'

export type NitroPlatform = 'ios' | 'android'

export interface NativeSigningIdentityInput {
  profile: 'development' | 'production'
  teamId?: string
  applicationIdentifierPrefix?: string
  packageName?: string
  certificateSha256?: string
}

export interface NativeSigningIdentity {
  profile: 'development' | 'production'
  teamId: string | null
  applicationIdentifierPrefix: string | null
  packageName: string | null
  certificateSha256: string | null
}

export interface NativeBuildMetadata {
  version: string
  build: string
  configurationSha256: string
  signing: NativeSigningIdentity
  /** Set only when a native build change is compatibility-relevant but not represented elsewhere. */
  compatibilityRevision?: string
}

export type NativeBuildInput = Omit<NativeBuildMetadata, 'configurationSha256' | 'signing'>

export interface RuntimeBuildConfig {
  applicationId: string
  bundleIdentifier: string
  platform: NitroPlatform
  architectures: string[]
  minimumOsVersion: string
  /** Required for native builds; OTA builds inherit the public identity from the target descriptor when omitted. */
  signing?: NativeSigningIdentityInput
  /** Required for native descriptor generation; OTA builds inherit it from the target descriptor. */
  nativeBuild?: NativeBuildInput
}

export interface NativeModuleDescriptor {
  name: string
  packageName: string
  version: string
  sourceSha256: string
}

export interface PatchDescriptor {
  path: string
  sha256: string
}

export interface RuntimeDescriptor {
  schemaVersion: typeof RUNTIME_DESCRIPTOR_SCHEMA_VERSION
  application: {
    id: string
    bundleIdentifier: string
  }
  platform: {
    os: NitroPlatform
    architectures: string[]
    minimumOsVersion: string
  }
  /** Native version/build are descriptive metadata and are excluded from the fingerprint by default. */
  nativeBuild: NativeBuildMetadata
  runtime: {
    bundleFormat: typeof HERMES_BUNDLE_FORMAT
    nitroUI: {
      cliVersion: string
      bundlerVersion: string
      coreVersion: string
      runtimeVersion: string
      rendererVersion: string
      navigationVersion: string
      layoutVersion: string
      layoutProviderVersion: string
      networkingVersion: string
      hermesPackageVersion: string
    }
    reactVersion: string
    nativeModules: NativeModuleDescriptor[]
    hermes: {
      frameworkId: string
      frameworkSourceSha256: string
      compilerVersion: string
      compilerSha256: string
      bytecodeVersion: number
      compilerFlags: string[]
      staticCompilerVersion: string
      staticCompilerSha256: string
      staticCompilerFlags: string[]
    }
    build: {
      packageManager: string
      bunVersion: string
      lockfileSha256: string
      patches: PatchDescriptor[]
      plugins: string[]
      reactCompiler: boolean
    }
    assets: {
      resolverVersion: typeof ASSET_RESOLVER_VERSION
      nativeAssetsSha256: string
    }
    manifest: {
      schemaVersion: typeof MANIFEST_SCHEMA_VERSION
    }
  }
  fingerprint: string
}

export interface BuildNitroBundleOptions {
  projectRoot: string
  outputDirectory: string
  mode: 'native' | 'ota'
  runtime: RuntimeBuildConfig
  /** Required for mode="ota". Must be embedded by the target native build. */
  targetRuntimePath?: string
  entry?: string
  reactCompiler?: boolean
}

export interface BuildNitroBundleResult {
  bundlePath: string
  bundleSha256: string
  bundleSize: number
  runtimeDescriptor: RuntimeDescriptor
  runtimePath: string
  fingerprintPath: string
  nativeFrameworkSourcePath?: string
  nativeAssetsDirectory?: string
}
