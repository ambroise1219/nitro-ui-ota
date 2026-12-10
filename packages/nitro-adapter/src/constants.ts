export const RUNTIME_DESCRIPTOR_SCHEMA_VERSION = 1 as const
export const ASSET_RESOLVER_VERSION = 1 as const
export const MANIFEST_SCHEMA_VERSION = 1 as const
export const HERMES_BUNDLE_FORMAT = 'hermes-hbc-v1' as const

// The framework ID extractor below is deliberately tied to the exact toolchain
// whose HBC guard format was inspected and smoke-tested. Unknown versions fail closed.
export const SUPPORTED_NITRO_UI_CLI_VERSION = '0.3.0'
export const SUPPORTED_NITRO_UI_BUNDLER_VERSION = '0.3.0'
export const SUPPORTED_NITRO_HERMES_PACKAGE_VERSION = '0.3.0'
export const SUPPORTED_HERMES_COMPILER_VERSION = '260318099.0.0'
export const SUPPORTED_HBC_BYTECODE_VERSION = 100
export const SUPPORTED_SHERMES_VERSION = 'Static Hermes JS Compiler v0.0'

export const HERMES_COMPILER_FLAGS = [
  '-O',
  '-g0',
  '-Xes6-block-scoping',
  '-Xasync-generators',
  '-emit-binary',
] as const

export const SHERMES_COMPILER_FLAGS = [
  '-O',
  '-g0',
  '-Xes6-block-scoping',
  '-Xasync-generators',
  '-w',
  '-emit-c',
  '-exported-unit=nitro_framework',
] as const

export const NITRO_BUNDLER_PLUGINS = [
  'nitro-ui-bundler/inlinePlatform',
  'nitro-ui-bundler/nativeAssets',
  'nitro-ui-bundler/optimizeNitroReexports',
  'nitro-ui-bundler/reactCompiler',
  'nitro-ui-bundler/removeRuntimeImports',
] as const
