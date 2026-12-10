import { readFile } from 'node:fs/promises'
import { canonicalJson, prettyCanonicalJson, sha256Ref } from './canonical.js'
import {
  ASSET_RESOLVER_VERSION,
  HERMES_BUNDLE_FORMAT,
  MANIFEST_SCHEMA_VERSION,
  RUNTIME_DESCRIPTOR_SCHEMA_VERSION,
} from './constants.js'
import type { RuntimeDescriptor } from './types.js'

type RecordValue = Record<string, unknown>

function isRecord(value: unknown): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isString)
}

function isSha256(value: unknown): value is string {
  return typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value)
}

function isSortedUnique(values: string[]): boolean {
  for (let index = 1; index < values.length; index += 1) {
    if ((values[index - 1] as string) >= (values[index] as string)) return false
  }
  return true
}

/** Runtime descriptors are a public, closed schema, not an arbitrary metadata envelope. */
function assertKeys(value: unknown, allowed: readonly string[], path: string): asserts value is RecordValue {
  if (!isRecord(value)) throw new Error('Invalid runtime descriptor object at ' + path + '.')
  for (const key of Reflect.ownKeys(value)) {
    const property = Object.getOwnPropertyDescriptor(value, key)
    if (typeof key !== 'string' || !allowed.includes(key) || !property?.enumerable || !('value' in property)) {
      throw new Error('Unknown or unsupported runtime descriptor property at ' + path + '.')
    }
  }
}

function assertDescriptorShape(value: unknown): void {
  assertKeys(value, ['schemaVersion', 'application', 'platform', 'nativeBuild', 'runtime', 'fingerprint'], '$')
  assertKeys(value.application, ['id', 'bundleIdentifier'], 'application')
  assertKeys(value.platform, ['os', 'architectures', 'minimumOsVersion'], 'platform')
  assertKeys(value.nativeBuild, ['version', 'build', 'configurationSha256', 'signing', 'compatibilityRevision'], 'nativeBuild')
  assertKeys(value.nativeBuild.signing, ['profile', 'teamId', 'applicationIdentifierPrefix', 'packageName', 'certificateSha256'], 'nativeBuild.signing')
  assertKeys(value.runtime, ['bundleFormat', 'nitroUI', 'reactVersion', 'nativeModules', 'hermes', 'build', 'assets', 'manifest'], 'runtime')
  const runtime = value.runtime
  assertKeys(runtime.nitroUI, ['cliVersion', 'bundlerVersion', 'coreVersion', 'runtimeVersion', 'rendererVersion', 'navigationVersion', 'layoutVersion', 'layoutProviderVersion', 'networkingVersion', 'hermesPackageVersion'], 'runtime.nitroUI')
  assertKeys(runtime.hermes, ['frameworkId', 'frameworkSourceSha256', 'compilerVersion', 'compilerSha256', 'bytecodeVersion', 'compilerFlags', 'staticCompilerVersion', 'staticCompilerSha256', 'staticCompilerFlags'], 'runtime.hermes')
  assertKeys(runtime.build, ['packageManager', 'bunVersion', 'lockfileSha256', 'patches', 'plugins', 'reactCompiler'], 'runtime.build')
  assertKeys(runtime.assets, ['resolverVersion', 'nativeAssetsSha256'], 'runtime.assets')
  assertKeys(runtime.manifest, ['schemaVersion'], 'runtime.manifest')
  if (!Array.isArray(runtime.nativeModules) || !Array.isArray(runtime.build.patches)) throw new Error('Runtime descriptor inventories must be arrays.')
  for (const entry of runtime.nativeModules) assertKeys(entry, ['name', 'packageName', 'version', 'sourceSha256'], 'runtime.nativeModules')
  for (const entry of runtime.build.patches) assertKeys(entry, ['path', 'sha256'], 'runtime.build.patches')
}

export function runtimeFingerprintPayload(descriptor: Omit<RuntimeDescriptor, 'fingerprint'> | RuntimeDescriptor): unknown {
  assertDescriptorShape(descriptor)
  const compatibilityRevision = descriptor.nativeBuild.compatibilityRevision
  if (compatibilityRevision !== undefined && !isString(compatibilityRevision)) {
    throw new Error('nativeBuild.compatibilityRevision must be a non-empty string when supplied.')
  }
  return {
    schemaVersion: descriptor.schemaVersion,
    application: descriptor.application,
    platform: descriptor.platform,
    runtime: descriptor.runtime,
    nativeBuild: {
      configurationSha256: descriptor.nativeBuild.configurationSha256,
      signing: descriptor.nativeBuild.signing,
      ...(compatibilityRevision ? { compatibilityRevision } : {}),
    },
  }
}

export function fingerprintRuntimeDescriptor(descriptor: Omit<RuntimeDescriptor, 'fingerprint'> | RuntimeDescriptor): string {
  return sha256Ref(canonicalJson(runtimeFingerprintPayload(descriptor)))
}

export function createRuntimeDescriptor(
  input: Omit<RuntimeDescriptor, 'fingerprint'>,
): RuntimeDescriptor {
  return {
    ...input,
    fingerprint: fingerprintRuntimeDescriptor(input),
  }
}

export function validateRuntimeDescriptor(value: unknown): RuntimeDescriptor {
  assertDescriptorShape(value)
  if (!isRecord(value)) throw new Error('Runtime descriptor must be a JSON object.')
  if (value.schemaVersion !== RUNTIME_DESCRIPTOR_SCHEMA_VERSION) {
    throw new Error(`Unsupported runtime descriptor schema ${String(value.schemaVersion)}.`)
  }
  if (!isRecord(value.application) || !isString(value.application.id) || !isString(value.application.bundleIdentifier)) {
    throw new Error('Runtime descriptor application identity is incomplete.')
  }
  if (
    !isRecord(value.platform)
    || (value.platform.os !== 'ios' && value.platform.os !== 'android')
    || !isStringArray(value.platform.architectures)
    || value.platform.architectures.length === 0
    || !isSortedUnique(value.platform.architectures)
    || !isString(value.platform.minimumOsVersion)
  ) {
    throw new Error('Runtime descriptor platform identity is incomplete.')
  }
  if (
    !isRecord(value.nativeBuild)
    || !isString(value.nativeBuild.version)
    || !isString(value.nativeBuild.build)
    || !isSha256(value.nativeBuild.configurationSha256)
    || (value.nativeBuild.compatibilityRevision !== undefined && !isString(value.nativeBuild.compatibilityRevision))
    || !isRecord(value.nativeBuild.signing)
  ) {
    throw new Error('Runtime descriptor native build metadata is incomplete.')
  }
  const signing = value.nativeBuild.signing
  if (
    (signing.profile !== 'development' && signing.profile !== 'production')
    || !(signing.teamId === null || isString(signing.teamId))
    || !(signing.applicationIdentifierPrefix === null || isString(signing.applicationIdentifierPrefix))
    || !(signing.packageName === null || isString(signing.packageName))
    || !(signing.certificateSha256 === null || isSha256(signing.certificateSha256))
  ) {
    throw new Error('Runtime descriptor native signing identity is incomplete.')
  }
  if (value.platform.os === 'ios') {
    if (signing.packageName !== null || signing.certificateSha256 !== null) {
      throw new Error('iOS runtime signing identity cannot contain Android package/certificate fields.')
    }
    if (signing.teamId !== null && !/^[A-Z0-9]{10}$/.test(signing.teamId as string)) {
      throw new Error('iOS runtime signing Team ID is malformed.')
    }
    if (signing.applicationIdentifierPrefix !== null && !/^[A-Z0-9]+\.?$/.test(signing.applicationIdentifierPrefix as string)) {
      throw new Error('iOS runtime application identifier prefix is malformed.')
    }
    if (signing.profile === 'production' && (!isString(signing.teamId) || !isString(signing.applicationIdentifierPrefix))) {
      throw new Error('Production iOS descriptors require a Team ID and application identifier prefix.')
    }
  } else {
    if (signing.teamId !== null || signing.applicationIdentifierPrefix !== null || !isString(signing.packageName)) {
      throw new Error('Android runtime signing identity requires a package name and no iOS signing fields.')
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(signing.packageName as string)) {
      throw new Error('Android runtime signing package name is malformed.')
    }
    if (signing.profile === 'production' && !isSha256(signing.certificateSha256)) {
      throw new Error('Production Android descriptors require the signing certificate SHA-256 digest.')
    }
  }
  if (!isRecord(value.runtime) || value.runtime.bundleFormat !== HERMES_BUNDLE_FORMAT) {
    throw new Error('Runtime descriptor bundle format is missing or unsupported.')
  }

  const runtime = value.runtime
  if (!isRecord(runtime.nitroUI)) throw new Error('Runtime descriptor NitroUI versions are missing.')
  for (const key of [
    'cliVersion',
    'bundlerVersion',
    'coreVersion',
    'runtimeVersion',
    'rendererVersion',
    'navigationVersion',
    'layoutVersion',
    'layoutProviderVersion',
    'networkingVersion',
    'hermesPackageVersion',
  ]) {
    if (!isString(runtime.nitroUI[key])) throw new Error(`Runtime descriptor runtime.nitroUI.${key} is missing.`)
  }
  if (!isString(runtime.reactVersion)) throw new Error('Runtime descriptor React version is missing.')
  if (!Array.isArray(runtime.nativeModules)) throw new Error('Runtime descriptor native module inventory is missing.')
  for (const [index, module] of runtime.nativeModules.entries()) {
    if (
      !isRecord(module)
      || !isString(module.name)
      || !isString(module.packageName)
      || !isString(module.version)
      || !isSha256(module.sourceSha256)
    ) {
      throw new Error(`Runtime descriptor nativeModules[${index}] is incomplete.`)
    }
  }
  const moduleNames = runtime.nativeModules.map((module) => (module as RecordValue).name as string)
  if (!isSortedUnique(moduleNames)) throw new Error('Runtime descriptor native modules must be sorted by unique name.')

  if (
    !isRecord(runtime.hermes)
    || !isSha256(runtime.hermes.frameworkId)
    || !isSha256(runtime.hermes.frameworkSourceSha256)
    || !isString(runtime.hermes.compilerVersion)
    || !isSha256(runtime.hermes.compilerSha256)
    || !Number.isInteger(runtime.hermes.bytecodeVersion)
    || !isStringArray(runtime.hermes.compilerFlags)
    || runtime.hermes.compilerFlags.length === 0
    || !isString(runtime.hermes.staticCompilerVersion)
    || !isSha256(runtime.hermes.staticCompilerSha256)
    || !isStringArray(runtime.hermes.staticCompilerFlags)
    || runtime.hermes.staticCompilerFlags.length === 0
  ) {
    throw new Error('Runtime descriptor Hermes compiler/framework compatibility data is incomplete.')
  }
  if (
    !isRecord(runtime.build)
    || !isString(runtime.build.packageManager)
    || !isString(runtime.build.bunVersion)
    || !isSha256(runtime.build.lockfileSha256)
    || !Array.isArray(runtime.build.patches)
    || !isStringArray(runtime.build.plugins)
    || runtime.build.plugins.length === 0
    || typeof runtime.build.reactCompiler !== 'boolean'
  ) {
    throw new Error('Runtime descriptor build inputs are incomplete.')
  }
  for (const [index, patch] of runtime.build.patches.entries()) {
    if (!isRecord(patch) || !isString(patch.path) || !isSha256(patch.sha256)) {
      throw new Error(`Runtime descriptor build.patches[${index}] is incomplete.`)
    }
  }
  const patchPaths = runtime.build.patches.map((patch) => (patch as RecordValue).path as string)
  if (!isSortedUnique(patchPaths)) throw new Error('Runtime descriptor patches must be sorted by unique path.')
  if (
    !isRecord(runtime.assets)
    || runtime.assets.resolverVersion !== ASSET_RESOLVER_VERSION
    || !isSha256(runtime.assets.nativeAssetsSha256)
  ) {
    throw new Error('Runtime descriptor asset resolver or native asset fingerprint is missing.')
  }
  if (!isRecord(runtime.manifest) || runtime.manifest.schemaVersion !== MANIFEST_SCHEMA_VERSION) {
    throw new Error('Runtime descriptor manifest schema version is missing or unsupported.')
  }
  if (!isSha256(value.fingerprint)) throw new Error('Runtime descriptor fingerprint is missing or malformed.')

  const descriptor = value as unknown as RuntimeDescriptor
  const expected = fingerprintRuntimeDescriptor(descriptor)
  if (descriptor.fingerprint !== expected) {
    throw new Error(`Runtime descriptor fingerprint is invalid; expected ${expected}.`)
  }
  return descriptor
}

function collectDifferences(left: unknown, right: unknown, path: string, differences: string[]): void {
  if (Array.isArray(left) || Array.isArray(right)) {
    if (!Array.isArray(left) || !Array.isArray(right) || canonicalJson(left) !== canonicalJson(right)) {
      differences.push(path)
    }
    return
  }
  if (isRecord(left) && isRecord(right)) {
    const keys = [...new Set([...Object.keys(left), ...Object.keys(right)])].sort()
    for (const key of keys) collectDifferences(left[key], right[key], path ? `${path}.${key}` : key, differences)
    return
  }
  if (left !== right) differences.push(path)
}

export class RuntimeCompatibilityError extends Error {
  readonly mismatches: string[]

  constructor(mismatches: string[]) {
    super(`Generated NitroUI bundle is incompatible with the target native runtime: ${mismatches.join(', ')}.`)
    this.name = 'RuntimeCompatibilityError'
    this.mismatches = mismatches
  }
}

export function assertRuntimeCompatible(target: RuntimeDescriptor, candidate: RuntimeDescriptor): void {
  if (target.fingerprint === candidate.fingerprint) return
  const mismatches: string[] = []
  collectDifferences(
    runtimeFingerprintPayload(target),
    runtimeFingerprintPayload(candidate),
    '',
    mismatches,
  )
  throw new RuntimeCompatibilityError(mismatches.length > 0 ? mismatches : ['fingerprint'])
}

export async function readRuntimeDescriptor(path: string): Promise<RuntimeDescriptor> {
  let parsed: unknown
  try {
    parsed = JSON.parse(await readFile(path, 'utf8'))
  } catch (error) {
    throw new Error(`Could not read target runtime descriptor at ${path}: ${String(error)}`)
  }
  return validateRuntimeDescriptor(parsed)
}

export function serializeRuntimeDescriptor(descriptor: RuntimeDescriptor): string {
  return prettyCanonicalJson(validateRuntimeDescriptor(descriptor))
}
