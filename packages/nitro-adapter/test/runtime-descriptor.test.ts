import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, test } from 'bun:test'
import {
  assertRuntimeCompatible,
  createRuntimeDescriptor,
  extractFrameworkIdFromHbc,
  fingerprintRuntimeDescriptor,
  readHbcHeader,
  RuntimeCompatibilityError,
  serializeRuntimeDescriptor,
  validateRuntimeDescriptor,
} from '../src'
import type { RuntimeDescriptor } from '../src'

const fixturePath = fileURLToPath(new URL('./fixtures/runtime-input.json', import.meta.url))
const guardPath = fileURLToPath(new URL('./fixtures/framework-guard.dump', import.meta.url))
const runtimeInput = JSON.parse(readFileSync(fixturePath, 'utf8')) as Omit<RuntimeDescriptor, 'fingerprint'>

describe('runtime descriptor', () => {
  test('rejects unknown metadata before fingerprinting, validating or serializing', () => {
    const descriptor = createRuntimeDescriptor(runtimeInput)
    const malicious = { ...descriptor, nativeBuild: { ...descriptor.nativeBuild, secret: 'DO_NOT_EMBED' } }
    expect(() => fingerprintRuntimeDescriptor(malicious)).toThrow('Unknown or unsupported')
    expect(() => validateRuntimeDescriptor(malicious)).toThrow('Unknown or unsupported')
    expect(() => serializeRuntimeDescriptor(malicious)).toThrow('Unknown or unsupported')
    expect(() => createRuntimeDescriptor({ ...runtimeInput, runtime: { ...runtimeInput.runtime, assets: { ...runtimeInput.runtime.assets, extra: 'private' } } } as typeof runtimeInput)).toThrow('Unknown or unsupported')
  })

  test('fingerprint is deterministic and excludes descriptive native version/build', () => {
    const first = createRuntimeDescriptor(runtimeInput)
    const second = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: { ...runtimeInput.nativeBuild, version: '9.9.9', build: '900' },
    })

    expect(first.fingerprint).toBe(fingerprintRuntimeDescriptor(runtimeInput))
    expect(second.fingerprint).toBe(first.fingerprint)
    expect(validateRuntimeDescriptor(first).fingerprint).toBe(first.fingerprint)
  })

  test('compatibility revision participates in the fingerprint', () => {
    const first = createRuntimeDescriptor(runtimeInput)
    const second = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: { ...runtimeInput.nativeBuild, compatibilityRevision: 'native-change-1' },
    })

    expect(second.fingerprint).not.toBe(first.fingerprint)
  })

  test('native project configuration and signing identity participate in the fingerprint', () => {
    const first = createRuntimeDescriptor(runtimeInput)
    const changedConfiguration = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        configurationSha256: `sha256:${'9'.repeat(64)}`,
      },
    })
    const changedSigning = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        signing: { ...runtimeInput.nativeBuild.signing, teamId: 'ABCDE12345' },
      },
    })

    expect(changedConfiguration.fingerprint).not.toBe(first.fingerprint)
    expect(changedSigning.fingerprint).not.toBe(first.fingerprint)
  })

  test('rejects a descriptor whose fingerprint was modified', () => {
    const descriptor = createRuntimeDescriptor(runtimeInput)
    expect(() => validateRuntimeDescriptor({ ...descriptor, fingerprint: `sha256:${'0'.repeat(64)}` })).toThrow(
      'Runtime descriptor fingerprint is invalid',
    )
  })

  test('requires public signing identity for production native descriptors', () => {
    const iosProduction = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        signing: {
          profile: 'production',
          teamId: 'ABCDE12345',
          applicationIdentifierPrefix: 'ABCDE12345.',
          packageName: null,
          certificateSha256: null,
        },
      },
    })
    expect(validateRuntimeDescriptor(iosProduction).nativeBuild.signing.teamId).toBe('ABCDE12345')
    const iosMissingPrefix = createRuntimeDescriptor({
      ...runtimeInput,
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        signing: {
          profile: 'production',
          teamId: 'ABCDE12345',
          applicationIdentifierPrefix: null,
          packageName: null,
          certificateSha256: null,
        },
      },
    })
    expect(() => validateRuntimeDescriptor(iosMissingPrefix)).toThrow('require a Team ID and application identifier prefix')

    const androidProduction = createRuntimeDescriptor({
      ...runtimeInput,
      platform: { ...runtimeInput.platform, os: 'android' },
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        signing: {
          profile: 'production',
          teamId: null,
          applicationIdentifierPrefix: null,
          packageName: 'com.example.fixture',
          certificateSha256: `sha256:${'a'.repeat(64)}`,
        },
      },
    })
    expect(validateRuntimeDescriptor(androidProduction).nativeBuild.signing.certificateSha256).toBe(
      `sha256:${'a'.repeat(64)}`,
    )

    const missingCertificate = createRuntimeDescriptor({
      ...runtimeInput,
      platform: { ...runtimeInput.platform, os: 'android' },
      nativeBuild: {
        ...runtimeInput.nativeBuild,
        signing: {
          profile: 'production',
          teamId: null,
          applicationIdentifierPrefix: null,
          packageName: 'com.example.fixture',
          certificateSha256: null,
        },
      },
    })
    expect(() => validateRuntimeDescriptor(missingCertificate)).toThrow('require the signing certificate SHA-256')
  })

  test('reports the exact runtime fields that prevent OTA compatibility', () => {
    const target = createRuntimeDescriptor(runtimeInput)
    const candidate = createRuntimeDescriptor({
      ...runtimeInput,
      runtime: {
        ...runtimeInput.runtime,
        hermes: {
          ...runtimeInput.runtime.hermes,
          frameworkId: `sha256:${'8'.repeat(64)}`,
          bytecodeVersion: 101,
        },
      },
    })

    try {
      assertRuntimeCompatible(target, candidate)
      throw new Error('Expected a runtime compatibility error.')
    } catch (error) {
      expect(error).toBeInstanceOf(RuntimeCompatibilityError)
      expect((error as RuntimeCompatibilityError).mismatches).toContain('runtime.hermes.frameworkId')
      expect((error as RuntimeCompatibilityError).mismatches).toContain('runtime.hermes.bytecodeVersion')
    }
  })
})

describe('Hermes metadata parsing', () => {
  test('extracts only the framework ID checked by the NitroUI HBC startup guard', () => {
    const prefix = '0123456789abcdef'
    const frameworkId = `${prefix}${'a'.repeat(48)}`
    const dump = readFileSync(guardPath, 'utf8')
    const bytecode = Buffer.from(`\0${frameworkId}\0`, 'ascii')

    expect(extractFrameworkIdFromHbc(dump, bytecode)).toBe(`sha256:${frameworkId}`)
  })

  test('fails closed when the disassembly guard is ambiguous or missing', () => {
    const prefix = '0123456789abcdef'
    const dump = readFileSync(guardPath, 'utf8')
    const bytecode = Buffer.from(`\0${prefix}${'a'.repeat(48)}\0${prefix}${'b'.repeat(48)}\0`, 'ascii')

    expect(() => extractFrameworkIdFromHbc(dump, bytecode)).toThrow('found 2 candidates')
    expect(() => extractFrameworkIdFromHbc('unrecognized HBC output', bytecode)).toThrow('does not contain')
  })

  test('checks HBC magic and reads its bytecode version', () => {
    const bytecode = Buffer.alloc(12)
    bytecode.writeBigUInt64LE(0x1f1903c103bc1fc6n, 0)
    bytecode.writeUInt32LE(100, 8)

    expect(readHbcHeader(bytecode)).toEqual({ version: 100 })
    bytecode.writeBigUInt64LE(0n, 0)
    expect(() => readHbcHeader(bytecode)).toThrow('not Hermes HBC bytecode')
  })
})
