import { cp, copyFile, mkdtemp, mkdir, readFile, readdir, realpath, rename, rm, stat, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { sha256Ref } from './canonical'
import {
  ASSET_RESOLVER_VERSION,
  HERMES_BUNDLE_FORMAT,
  MANIFEST_SCHEMA_VERSION,
  NITRO_BUNDLER_PLUGINS,
  RUNTIME_DESCRIPTOR_SCHEMA_VERSION,
} from './constants'
import { inspectHermesBuild } from './hermes'
import {
  detectIosSigningDefaults,
  hashDirectory,
  hashNativeProjectConfiguration,
  inspectNitroProject,
} from './project'
import {
  assertRuntimeCompatible,
  createRuntimeDescriptor,
  readRuntimeDescriptor,
  serializeRuntimeDescriptor,
} from './runtime-descriptor'
import type {
  BuildNitroBundleOptions,
  BuildNitroBundleResult,
  NativeBuildInput,
  NativeBuildMetadata,
  NativeSigningIdentity,
  NativeSigningIdentityInput,
  RuntimeDescriptor,
} from './types'

function validateBuildOptions(options: BuildNitroBundleOptions): void {
  if (!options.projectRoot) throw new Error('projectRoot is required.')
  if (!options.outputDirectory) throw new Error('outputDirectory is required.')
  if (options.mode !== 'native' && options.mode !== 'ota') throw new Error('mode must be "native" or "ota".')
  if (!options.runtime.applicationId.trim()) throw new Error('runtime.applicationId is required.')
  if (!options.runtime.bundleIdentifier.trim()) throw new Error('runtime.bundleIdentifier is required.')
  if (options.runtime.platform !== 'ios' && options.runtime.platform !== 'android') {
    throw new Error('runtime.platform must be "ios" or "android".')
  }
  if (!Array.isArray(options.runtime.architectures) || options.runtime.architectures.length === 0) {
    throw new Error('runtime.architectures must contain at least one architecture.')
  }
  if (options.runtime.architectures.some((architecture) => !architecture.trim())) {
    throw new Error('runtime.architectures cannot contain empty values.')
  }
  if (!options.runtime.minimumOsVersion.trim()) throw new Error('runtime.minimumOsVersion is required.')
  if (options.mode === 'native' && !options.runtime.nativeBuild) {
    throw new Error('runtime.nativeBuild.version and runtime.nativeBuild.build are required in native mode.')
  }
  if (options.mode === 'native' && !options.runtime.signing?.profile) {
    throw new Error('runtime.signing.profile is required in native mode.')
  }
  if (options.mode === 'ota' && !options.targetRuntimePath) {
    throw new Error('targetRuntimePath is required in OTA mode.')
  }
}

function normalizeNativeBuildMetadata(
  mode: BuildNitroBundleOptions['mode'],
  supplied: NativeBuildInput | undefined,
  target: RuntimeDescriptor | undefined,
  configurationSha256: string,
  signing: NativeSigningIdentity,
): NativeBuildMetadata {
  if (mode === 'native') {
    if (!supplied || !supplied.version.trim() || !supplied.build.trim()) {
      throw new Error('Native runtime generation requires non-empty nativeBuild.version and nativeBuild.build.')
    }
    return {
      version: supplied.version,
      build: supplied.build,
      ...(supplied.compatibilityRevision !== undefined ? { compatibilityRevision: supplied.compatibilityRevision } : {}),
      configurationSha256,
      signing,
    }
  }
  if (!target) throw new Error('OTA build is missing its target runtime descriptor.')
  if (supplied) {
    if (supplied.version !== target.nativeBuild.version || supplied.build !== target.nativeBuild.build) {
      throw new Error('OTA native version/build metadata must match the target runtime descriptor.')
    }
    if (
      supplied.compatibilityRevision !== undefined
      && supplied.compatibilityRevision !== target.nativeBuild.compatibilityRevision
    ) {
      throw new Error('OTA compatibilityRevision must match the target runtime descriptor.')
    }
  }
  return {
    version: target.nativeBuild.version,
    build: target.nativeBuild.build,
    ...(target.nativeBuild.compatibilityRevision !== undefined ? { compatibilityRevision: target.nativeBuild.compatibilityRevision } : {}),
    configurationSha256,
    signing,
  }
}

function chooseDetectedSigningValue(
  supplied: string | undefined,
  detected: string[],
  target: string | null | undefined,
  label: string,
): string | null {
  if (supplied !== undefined) {
    if (detected.length > 0 && !detected.includes(supplied)) {
      throw new Error(`runtime.signing.${label} does not match the native project build settings.`)
    }
    return supplied
  }
  if (target && detected.includes(target)) return target
  if (detected.length === 1) return detected[0] as string
  if (detected.length > 1) throw new Error(`Multiple ${label} values were found; supply runtime.signing.${label} explicitly.`)
  return target ?? null
}

async function normalizeNativeSigningIdentity(
  projectRoot: string,
  platform: BuildNitroBundleOptions['runtime']['platform'],
  bundleIdentifier: string,
  supplied: NativeSigningIdentityInput | undefined,
  target: RuntimeDescriptor | undefined,
): Promise<NativeSigningIdentity> {
  const targetSigning = target?.nativeBuild.signing
  const profile = supplied?.profile ?? targetSigning?.profile
  if (profile !== 'development' && profile !== 'production') {
    throw new Error('Native signing profile must be explicitly set to development or production for a native build.')
  }
  if (targetSigning && supplied?.profile && supplied.profile !== targetSigning.profile) {
    throw new Error('runtime.signing.profile must match the target native runtime descriptor.')
  }

  if (platform === 'ios') {
    if (supplied?.packageName !== undefined || supplied?.certificateSha256 !== undefined) {
      throw new Error('iOS signing input cannot contain Android packageName or certificateSha256 fields.')
    }
    const detected = await detectIosSigningDefaults(projectRoot)
    const teamId = chooseDetectedSigningValue(
      supplied?.teamId,
      detected.teamIds,
      targetSigning?.teamId,
      'teamId',
    )
    const applicationIdentifierPrefix = chooseDetectedSigningValue(
      supplied?.applicationIdentifierPrefix,
      detected.applicationIdentifierPrefixes,
      targetSigning?.applicationIdentifierPrefix,
      'applicationIdentifierPrefix',
    )
    if (teamId && !/^[A-Z0-9]{10}$/.test(teamId)) throw new Error('iOS Team ID must contain 10 uppercase letters or digits.')
    if (applicationIdentifierPrefix && !/^[A-Z0-9]+\.?$/.test(applicationIdentifierPrefix)) {
      throw new Error('iOS application identifier prefix contains unsupported characters.')
    }
    if (profile === 'production' && (!teamId || !applicationIdentifierPrefix)) {
      throw new Error('Production iOS builds require runtime.signing.teamId and runtime.signing.applicationIdentifierPrefix.')
    }
    return {
      profile,
      teamId,
      applicationIdentifierPrefix,
      packageName: null,
      certificateSha256: null,
    }
  }

  if (supplied?.teamId !== undefined || supplied?.applicationIdentifierPrefix !== undefined) {
    throw new Error('Android signing input cannot contain iOS teamId or applicationIdentifierPrefix fields.')
  }
  const packageName = supplied?.packageName ?? targetSigning?.packageName ?? bundleIdentifier
  const certificateSha256 = supplied?.certificateSha256 ?? targetSigning?.certificateSha256 ?? null
  if (!packageName.trim()) throw new Error('Android signing packageName is required.')
  if (certificateSha256 !== null && !/^sha256:[0-9a-f]{64}$/.test(certificateSha256)) {
    throw new Error('Android signing certificateSha256 must use the sha256:<64 lowercase hex> format.')
  }
  if (profile === 'production' && certificateSha256 === null) {
    throw new Error('Production Android builds require runtime.signing.certificateSha256 from the public signing certificate.')
  }
  return {
    profile,
    teamId: null,
    applicationIdentifierPrefix: null,
    packageName,
    certificateSha256,
  }
}

async function replaceGeneratedPath(source: string, destination: string): Promise<void> {
  const backup = `${destination}.previous-${process.pid}`
  let movedPrevious = false
  try {
    await rm(backup, { recursive: true, force: true })
    try {
      await rename(destination, backup)
      movedPrevious = true
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    await rename(source, destination)
    if (movedPrevious) await rm(backup, { recursive: true, force: true })
  } catch (error) {
    if (movedPrevious && !existsSync(destination)) await rename(backup, destination)
    throw error
  }
}

async function assertOutputDirectoryOutsideNativeProject(
  projectRoot: string,
  outputDirectory: string,
): Promise<void> {
  const realOutputDirectory = await realpath(outputDirectory)
  for (const platform of ['ios', 'android'] as const) {
    const nativeProjectPath = join(projectRoot, platform)
    if (!existsSync(nativeProjectPath)) continue
    const nativeProjectRoot = await realpath(nativeProjectPath)
    const outputRelativeToNativeProject = relative(nativeProjectRoot, realOutputDirectory)
    const outputIsOutsideNativeProject =
      outputRelativeToNativeProject === '..'
      || outputRelativeToNativeProject.startsWith(`..${sep}`)
      || isAbsolute(outputRelativeToNativeProject)
    if (!outputIsOutsideNativeProject) {
      throw new Error(`Build output must live outside the ${platform}/ native project directory.`)
    }
  }
}

/**
 * Build a NitroUI Static Hermes bundle. Native mode emits the native framework
 * source/assets and the descriptor that must be embedded by the native build.
 * OTA mode emits only app HBC + descriptor sidecars after exact compatibility
 * with the supplied native descriptor has been proven.
 */
export async function buildNitroBundle(options: BuildNitroBundleOptions): Promise<BuildNitroBundleResult> {
  validateBuildOptions(options)
  const projectRoot = await realpath(resolve(options.projectRoot))
  const outputDirectory = resolve(projectRoot, options.outputDirectory)
  const targetRuntimePath = options.mode === 'ota'
    ? await realpath(resolve(projectRoot, options.targetRuntimePath as string))
    : undefined
  const targetRuntime = targetRuntimePath ? await readRuntimeDescriptor(targetRuntimePath) : undefined
  if (targetRuntime) {
    const targetFingerprintPath = join(dirname(targetRuntimePath as string), 'runtime.fingerprint')
    let targetFingerprint: string
    try {
      targetFingerprint = (await readFile(targetFingerprintPath, 'utf8')).trim()
    } catch {
      throw new Error(`Target native runtime fingerprint sidecar is missing: ${targetFingerprintPath}.`)
    }
    if (targetFingerprint !== targetRuntime.fingerprint) {
      throw new Error('Target runtime.json and runtime.fingerprint sidecar do not match.')
    }
  }

  const runtimeConfig = options.runtime
  const architectures = [...new Set(runtimeConfig.architectures)].sort()
  if (architectures.length !== runtimeConfig.architectures.length) {
    throw new Error('runtime.architectures cannot contain duplicates.')
  }
  const [project, nativeConfigurationSha256, signing] = await Promise.all([
    inspectNitroProject(
      projectRoot,
      runtimeConfig.platform,
      options.reactCompiler,
      options.entry,
    ),
    hashNativeProjectConfiguration(projectRoot, runtimeConfig.platform),
    normalizeNativeSigningIdentity(
      projectRoot,
      runtimeConfig.platform,
      runtimeConfig.bundleIdentifier,
      runtimeConfig.signing,
      targetRuntime,
    ),
  ])
  const nativeBuild = normalizeNativeBuildMetadata(
    options.mode,
    runtimeConfig.nativeBuild,
    targetRuntime,
    nativeConfigurationSha256,
    signing,
  )

  const temporaryRoot = await mkdtemp(join(tmpdir(), 'ota-nitro-build-'))
  const bytecodePath = join(temporaryRoot, 'main.hbc')
  const frameworkSourcePath = join(temporaryRoot, 'NitroUIFramework.c')
  const nativeAssetsPath = join(
    temporaryRoot,
    runtimeConfig.platform === 'ios' ? 'NitroUIImages.xcassets' : 'android-assets',
  )

  try {
    await project.toolchain.bundleStaticFramework(
      project.entry,
      bytecodePath,
      frameworkSourcePath,
      nativeAssetsPath,
      runtimeConfig.platform,
      project.reactCompiler,
    )

    const [hermes, nativeAssetsSha256, bytecode] = await Promise.all([
      inspectHermesBuild(
        bytecodePath,
        frameworkSourcePath,
        project.toolchain.hermescPath,
        project.toolchain.shermesPath,
      ),
      hashDirectory(nativeAssetsPath, temporaryRoot),
      readFile(bytecodePath),
    ])

    const runtimeDescriptor = createRuntimeDescriptor({
      schemaVersion: RUNTIME_DESCRIPTOR_SCHEMA_VERSION,
      application: {
        id: runtimeConfig.applicationId,
        bundleIdentifier: runtimeConfig.bundleIdentifier,
      },
      platform: {
        os: runtimeConfig.platform,
        architectures,
        minimumOsVersion: runtimeConfig.minimumOsVersion,
      },
      nativeBuild,
      runtime: {
        bundleFormat: HERMES_BUNDLE_FORMAT,
        nitroUI: {
          cliVersion: project.toolchain.versions.cliVersion,
          bundlerVersion: project.toolchain.versions.bundlerVersion,
          coreVersion: project.toolchain.versions.coreVersion,
          runtimeVersion: project.toolchain.versions.runtimeVersion,
          rendererVersion: project.toolchain.versions.rendererVersion,
          navigationVersion: project.toolchain.versions.navigationVersion,
          layoutVersion: project.toolchain.versions.layoutVersion,
          layoutProviderVersion: project.toolchain.versions.layoutProviderVersion,
          networkingVersion: project.toolchain.versions.networkingVersion,
          hermesPackageVersion: project.toolchain.versions.hermesPackageVersion,
        },
        reactVersion: project.toolchain.versions.reactVersion,
        nativeModules: project.nativeModules,
        hermes,
        build: {
          packageManager: project.packageManager,
          bunVersion: project.bunVersion,
          lockfileSha256: project.lockfileSha256,
          patches: project.patches,
          plugins: NITRO_BUNDLER_PLUGINS.filter((plugin) => project.reactCompiler || plugin !== 'nitro-ui-bundler/reactCompiler'),
          reactCompiler: project.reactCompiler,
        },
        assets: {
          resolverVersion: ASSET_RESOLVER_VERSION,
          nativeAssetsSha256,
        },
        manifest: {
          schemaVersion: MANIFEST_SCHEMA_VERSION,
        },
      },
    })

    if (targetRuntime) assertRuntimeCompatible(targetRuntime, runtimeDescriptor)

    if (options.mode === 'ota' && existsSync(outputDirectory)) {
      const allowedFiles = new Set(['main.hbc', 'runtime.json', 'runtime.fingerprint'])
      const unexpectedFiles = (await readdir(outputDirectory)).filter((name) => !allowedFiles.has(name))
      if (unexpectedFiles.length > 0) {
        throw new Error(`OTA output directory must be dedicated to HBC artifacts; unexpected entries: ${unexpectedFiles.join(', ')}.`)
      }
    }

    await mkdir(outputDirectory, { recursive: true })
    await assertOutputDirectoryOutsideNativeProject(projectRoot, outputDirectory)
    const stagingDirectory = await mkdtemp(join(outputDirectory, '.ota-build-'))
    const stagedBundlePath = join(stagingDirectory, 'main.hbc')
    const stagedRuntimePath = join(stagingDirectory, 'runtime.json')
    const stagedFingerprintPath = join(stagingDirectory, 'runtime.fingerprint')
    const finalBundlePath = join(outputDirectory, 'main.hbc')
    const finalRuntimePath = join(outputDirectory, 'runtime.json')
    const finalFingerprintPath = join(outputDirectory, 'runtime.fingerprint')
    let finalFrameworkPath: string | undefined
    let finalAssetsPath: string | undefined

    try {
      await copyFile(bytecodePath, stagedBundlePath)
      await writeFile(stagedRuntimePath, serializeRuntimeDescriptor(runtimeDescriptor), 'utf8')
      await writeFile(stagedFingerprintPath, `${runtimeDescriptor.fingerprint}\n`, 'utf8')

      if (options.mode === 'native') {
        const stagedFrameworkPath = join(stagingDirectory, 'NitroUIFramework.c')
        const stagedAssetsPath = join(stagingDirectory, 'native-assets')
        await copyFile(frameworkSourcePath, stagedFrameworkPath)
        await cp(nativeAssetsPath, stagedAssetsPath, { recursive: true })
        finalFrameworkPath = join(outputDirectory, 'NitroUIFramework.c')
        finalAssetsPath = join(outputDirectory, 'native-assets')
        await replaceGeneratedPath(stagedFrameworkPath, finalFrameworkPath)
        await replaceGeneratedPath(stagedAssetsPath, finalAssetsPath)
      }

      await replaceGeneratedPath(stagedBundlePath, finalBundlePath)
      await replaceGeneratedPath(stagedRuntimePath, finalRuntimePath)
      await replaceGeneratedPath(stagedFingerprintPath, finalFingerprintPath)
    } finally {
      await rm(stagingDirectory, { recursive: true, force: true })
    }

    const bundleInfo = await stat(finalBundlePath)
    const bundleSha256 = sha256Ref(await readFile(finalBundlePath))
    return {
      bundlePath: finalBundlePath,
      bundleSha256,
      bundleSize: bundleInfo.size,
      runtimeDescriptor,
      runtimePath: finalRuntimePath,
      fingerprintPath: finalFingerprintPath,
      ...(finalFrameworkPath ? { nativeFrameworkSourcePath: finalFrameworkPath } : {}),
      ...(finalAssetsPath ? { nativeAssetsDirectory: finalAssetsPath } : {}),
    }
  } finally {
    await rm(temporaryRoot, { recursive: true, force: true })
  }
}
