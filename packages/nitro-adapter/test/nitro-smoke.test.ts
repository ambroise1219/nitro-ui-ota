import { existsSync } from 'node:fs'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, test } from 'bun:test'
import { buildNitroBundle, readHbcHeader, type BuildNitroBundleOptions } from '../src'

const projectRoot = process.env.NITRO_UI_PROJECT_ROOT

describe('installed NitroUI release bundler smoke test', () => {
  if (!projectRoot) {
    test.skip('set NITRO_UI_PROJECT_ROOT to a NitroUI app with installed nitro-ui-cli 0.3.0', () => {})
    return
  }

  test('builds iOS and Android HBC, then emits an OTA-only artifact against the native descriptor', async () => {
    const outputRoot = await mkdtemp(join(tmpdir(), 'ota-nitro-smoke-test-'))
    try {
      const nativeBuilds = new Map<string, Awaited<ReturnType<typeof buildNitroBundle>>>()
      for (const platform of ['ios', 'android'] as const) {
        const native = await buildNitroBundle({
          projectRoot,
          outputDirectory: join(outputRoot, `native-${platform}`),
          mode: 'native',
          runtime: {
            applicationId: 'smoke-app',
            bundleIdentifier: 'com.example.smoke',
            platform,
            architectures: [platform === 'ios' ? 'arm64' : 'arm64-v8a'],
            minimumOsVersion: platform === 'ios' ? '16.0' : '26',
            signing: { profile: 'development' },
            nativeBuild: { version: '0.0.0', build: '0' },
          },
        })
        nativeBuilds.set(platform, native)

        expect(readHbcHeader(await readFile(native.bundlePath))).toEqual({ version: 100 })
        expect(native.runtimeDescriptor.runtime.hermes.frameworkId).toMatch(/^sha256:[0-9a-f]{64}$/)
        expect(native.nativeFrameworkSourcePath && existsSync(native.nativeFrameworkSourcePath)).toBe(true)
        expect(native.nativeAssetsDirectory && existsSync(native.nativeAssetsDirectory)).toBe(true)
      }

      const iosNative = nativeBuilds.get('ios')
      if (!iosNative) throw new Error('iOS native smoke build did not produce a result.')
      const otaOutput = join(outputRoot, 'ota-ios')
      const otaOptions: BuildNitroBundleOptions = {
        projectRoot,
        outputDirectory: otaOutput,
        mode: 'ota',
        targetRuntimePath: iosNative.runtimePath,
        runtime: {
          applicationId: 'smoke-app',
          bundleIdentifier: 'com.example.smoke',
          platform: 'ios',
          architectures: ['arm64'],
          minimumOsVersion: '16.0',
        },
      }
      const originalFingerprint = await readFile(iosNative.fingerprintPath, 'utf8')
      await writeFile(iosNative.fingerprintPath, `sha256:${'0'.repeat(64)}\n`)
      await expect(buildNitroBundle(otaOptions)).rejects.toThrow('runtime.json and runtime.fingerprint sidecar do not match')
      await writeFile(iosNative.fingerprintPath, originalFingerprint)

      const ota = await buildNitroBundle(otaOptions)
      expect(ota.runtimeDescriptor.fingerprint).toBe(iosNative.runtimeDescriptor.fingerprint)
      expect((await readdir(otaOutput)).sort()).toEqual(['main.hbc', 'runtime.fingerprint', 'runtime.json'])
    } finally {
      await rm(outputRoot, { recursive: true, force: true })
    }
  }, 120_000)
})
