import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, test } from 'bun:test'
import { detectIosSigningDefaults, hashNativeProjectConfiguration } from '../src/project'

describe('native project configuration fingerprint', () => {
  test('covers iOS source and Xcode/Pod configuration while excluding local and generated files', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ota-native-ios-fingerprint-'))
    try {
      await mkdir(join(root, 'ios', 'App'), { recursive: true })
      await mkdir(join(root, 'ios', 'App.xcodeproj'), { recursive: true })
      await mkdir(join(root, 'ios', 'Pods'), { recursive: true })
      await mkdir(join(root, 'ios', 'DerivedData'), { recursive: true })
      await mkdir(join(root, 'ios', 'xcuserdata', 'ambroise.xcuserdatad'), { recursive: true })
      await writeFile(join(root, 'ios', 'App', 'AppDelegate.swift'), 'final class AppDelegate {}\n')
      await writeFile(
        join(root, 'ios', 'App.xcodeproj', 'project.pbxproj'),
        'DEVELOPMENT_TEAM = ABCDE12345;\nAPPLICATION_IDENTIFIER_PREFIX = ABCDE12345.;\nPRODUCT_BUNDLE_IDENTIFIER = com.example.app;\n',
      )
      await writeFile(join(root, 'ios', 'Podfile.lock'), 'PODS:\n  - NitroUI (0.3.0)\n')
      await writeFile(join(root, 'ios', 'Pods', 'Generated.swift'), 'ignored generated dependency source')
      await writeFile(join(root, 'ios', 'DerivedData', 'Generated.swift'), 'ignored build output')
      await writeFile(join(root, 'ios', 'xcuserdata', 'ambroise.xcuserdatad', 'User.xcuserstate'), 'ignored user state')
      await writeFile(join(root, 'ios', 'GoogleService-Info.plist'), 'private config')
      await writeFile(join(root, 'ios', 'local.properties'), 'sdk.dir=/machine/local/path')

      const first = await hashNativeProjectConfiguration(root, 'ios')
      await writeFile(
        join(root, 'ios', 'App.xcodeproj', 'project.pbxproj'),
        'DEVELOPMENT_TEAM = ZYXWV98765;\nAPPLICATION_IDENTIFIER_PREFIX = ABCDE12345.;\nPRODUCT_BUNDLE_IDENTIFIER = com.example.app;\n',
      )
      await writeFile(join(root, 'ios', 'Pods', 'Generated.swift'), 'changed ignored dependency source')
      await writeFile(join(root, 'ios', 'DerivedData', 'Generated.swift'), 'changed ignored build output')
      await writeFile(join(root, 'ios', 'local.properties'), 'sdk.dir=/another/machine/path')
      expect(await hashNativeProjectConfiguration(root, 'ios')).toBe(first)
      expect((await detectIosSigningDefaults(root)).teamIds).toEqual(['ZYXWV98765'])

      await writeFile(join(root, 'ios', 'App', 'AppDelegate.swift'), 'final class AppDelegate { func boot() {} }\n')
      expect(await hashNativeProjectConfiguration(root, 'ios')).not.toBe(first)
      expect(await detectIosSigningDefaults(root)).toEqual({
        teamIds: ['ZYXWV98765'],
        applicationIdentifierPrefixes: ['ABCDE12345.'],
      })
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })

  test('covers Android source, manifests and Gradle configuration but excludes local signing files', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ota-native-android-fingerprint-'))
    try {
      await mkdir(join(root, 'android', 'app', 'src', 'main', 'java', 'com', 'example'), { recursive: true })
      await mkdir(join(root, 'android', 'app', 'build', 'generated'), { recursive: true })
      await mkdir(join(root, 'android', 'gradle', 'wrapper'), { recursive: true })
      await writeFile(
        join(root, 'android', 'app', 'src', 'main', 'java', 'com', 'example', 'MainActivity.kt'),
        'class MainActivity\n',
      )
      await writeFile(
        join(root, 'android', 'app', 'build.gradle.kts'),
        'android { namespace = "com.example.app" }\nsigningConfig = signingConfigs.getByName("release")\nstorePassword = "first-secret"\n',
      )
      await writeFile(join(root, 'android', 'app', 'src', 'main', 'AndroidManifest.xml'), '<manifest />\n')
      await writeFile(join(root, 'android', 'gradle', 'wrapper', 'gradle-wrapper.properties'), 'distributionUrl=gradle.zip\n')
      await writeFile(join(root, 'android', 'local.properties'), 'sdk.dir=/machine/local/path')
      await writeFile(join(root, 'android', 'app', 'keystore.properties'), 'storePassword=never-read')
      await writeFile(join(root, 'android', 'app', 'build', 'generated', 'Generated.kt'), 'ignored build output')

      const first = await hashNativeProjectConfiguration(root, 'android')
      await writeFile(
        join(root, 'android', 'app', 'build.gradle.kts'),
        'android { namespace = "com.example.app" }\nsigningConfig = signingConfigs.getByName("release")\nstorePassword = "second-secret"\n',
      )
      await writeFile(join(root, 'android', 'local.properties'), 'sdk.dir=/another/machine/path')
      await writeFile(join(root, 'android', 'app', 'keystore.properties'), 'storePassword=changed')
      await writeFile(join(root, 'android', 'app', 'build', 'generated', 'Generated.kt'), 'changed ignored output')
      expect(await hashNativeProjectConfiguration(root, 'android')).toBe(first)

      await writeFile(join(root, 'android', 'app', 'build.gradle.kts'), 'android { namespace = "com.example.changed" }\n')
      expect(await hashNativeProjectConfiguration(root, 'android')).not.toBe(first)
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })

  test('rejects a platform project directory that resolves outside the application root', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ota-native-root-'))
    const outside = await mkdtemp(join(tmpdir(), 'ota-native-outside-'))
    try {
      await writeFile(join(outside, 'AppDelegate.swift'), 'class AppDelegate {}')
      await symlink(outside, join(root, 'ios'), 'dir')
      await expect(hashNativeProjectConfiguration(root, 'ios')).rejects.toThrow('resolves outside the application project')
    } finally {
      await rm(root, { recursive: true, force: true })
      await rm(outside, { recursive: true, force: true })
    }
  })
})
