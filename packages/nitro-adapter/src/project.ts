import { createRequire } from 'node:module'
import { existsSync, readFileSync } from 'node:fs'
import { realpath } from 'node:fs/promises'
import { readContainedDirectory, readContainedFile, readFileWithin, snapshotChild, snapshotContainedPath, verifySnapshot, type ContainedSnapshot } from './contained-file'
import { createHash } from 'node:crypto'
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  SUPPORTED_NITRO_HERMES_PACKAGE_VERSION,
  SUPPORTED_NITRO_UI_BUNDLER_VERSION,
  SUPPORTED_NITRO_UI_CLI_VERSION,
} from './constants'
import type { NativeModuleDescriptor, NitroPlatform, PatchDescriptor } from './types'

export interface NitroToolchain {
  bundleStaticFramework: (
    entry: string,
    file: string,
    frameworkSource: string,
    assetsDirectory: string,
    platform?: NitroPlatform,
    reactCompiler?: boolean,
  ) => Promise<void>
  hermescPath: string
  shermesPath: string
  versions: {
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
    reactVersion: string
  }
}

export interface ProjectBuildInputs {
  entry: string
  reactCompiler: boolean
  packageManager: string
  bunVersion: string
  lockfileSha256: string
  patches: PatchDescriptor[]
  nativeModules: NativeModuleDescriptor[]
  toolchain: NitroToolchain
}

interface PackageJson {
  name?: string
  version?: string
  packageManager?: string
  patchedDependencies?: Record<string, string>
  [key: string]: unknown
}

interface NativePackageModule {
  directory?: string
  name?: string
  wrapper?: string
}

interface NativePackagesManifest {
  projectRoot?: string
  modules?: NativePackageModule[]
}

const IGNORED_DIRECTORY_NAMES = new Set([
  '.git',
  '.gradle',
  '.cache',
  'DerivedData',
  'Pods',
  'build',
  'dist',
  'node_modules',
  'xcuserdata',
  '.swiftpm',
  '.build',
  '.idea',
  'Carthage',
  'captures',
  'intermediates',
  'outputs',
  'reports',
  'Reports',
  'tmp',
  'out',
])

const IOS_NATIVE_EXTENSIONS = new Set([
  '.swift', '.m', '.mm', '.h', '.hpp', '.c', '.cc', '.cpp', '.plist', '.entitlements',
  '.xcconfig', '.pbxproj', '.xcscheme', '.xcworkspacedata', '.modulemap', '.xcprivacy',
  '.lock', '.lockfile',
])

const ANDROID_NATIVE_EXTENSIONS = new Set([
  '.kt', '.java', '.cpp', '.h', '.hpp', '.c', '.cc', '.cmake', '.xml', '.pro', '.toml',
  '.gradle', '.kts', '.properties', '.lock', '.lockfile',
])

const IOS_NATIVE_FILENAMES = new Set([
  'Podfile', 'Podfile.lock', 'Package.swift', 'Package.resolved', 'Info.plist',
  'PrivacyInfo.xcprivacy', 'project.pbxproj',
])

const ANDROID_NATIVE_FILENAMES = new Set([
  'build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts',
  'gradle.properties', 'gradle-wrapper.properties', 'gradle.lockfile',
  'libs.versions.toml', 'CMakeLists.txt', 'AndroidManifest.xml', 'proguard-rules.pro',
])

const SECRET_OR_LOCAL_NATIVE_FILES = new Set([
  'local.properties', 'key.properties', 'keystore.properties', 'signing.properties', 'secrets.properties',
  'credentials.plist', 'Credentials.plist', 'secrets.plist', 'Secrets.plist',
  'google-services.json', 'GoogleService-Info.plist', 'service-account.json', 'firebase-adminsdk.json',
])

function assertContainedPath(root: string, target: string, label: string): void {
  const pathFromRoot = relative(root, target)
  if (pathFromRoot === '..' || pathFromRoot.startsWith(`..${sep}`) || isAbsolute(pathFromRoot)) {
    throw new Error(`${label} resolves outside the application project.`)
  }
}

function readJsonFile<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T
}

function resolvePackageJson(requireFrom: NodeRequire, packageName: string): string {
  try {
    return requireFrom.resolve(`${packageName}/package.json`)
  } catch {
    const entry = requireFrom.resolve(packageName)
    let directory = dirname(entry)
    while (true) {
      const candidate = join(directory, 'package.json')
      if (existsSync(candidate)) {
        const packageJson = readJsonFile<PackageJson>(candidate)
        if (packageJson.name === packageName) return candidate
      }
      const parent = dirname(directory)
      if (parent === directory) break
      directory = parent
    }
  }
  throw new Error(`Could not resolve ${packageName} from the NitroUI application.`)
}

function packageInfo(requireFrom: NodeRequire, packageName: string): { path: string; json: PackageJson } {
  const path = resolvePackageJson(requireFrom, packageName)
  const json = readJsonFile<PackageJson>(path)
  if (typeof json.version !== 'string' || json.version.length === 0) {
    throw new Error(`Package ${packageName} does not declare a version.`)
  }
  return { path, json }
}

async function collectFiles(directory: string, root = directory): Promise<Array<{ path: string; relativePath: string; snapshot: ContainedSnapshot }>> {
  const files: Array<{ path: string; relativePath: string; snapshot: ContainedSnapshot }> = []
  async function visit(current: string, snapshot: ContainedSnapshot): Promise<void> {
    const entries = await readContainedDirectory(snapshot)
    entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0)
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        if (IGNORED_DIRECTORY_NAMES.has(entry.name)) continue
        throw new Error(`Refusing to fingerprint symlink ${join(current, entry.name)}.`)
      }
      if (entry.isDirectory() && IGNORED_DIRECTORY_NAMES.has(entry.name)) continue
      const path = join(current, entry.name)
      if (entry.isDirectory()) {
        await visit(path, await snapshotChild(snapshot, path))
      } else if (entry.isFile() && entry.name !== '.DS_Store') {
        files.push({ path, relativePath: relative(directory, path).split(sep).join('/'), snapshot: await snapshotChild(snapshot, path) })
      }
    }
  }
  await visit(directory, await snapshotContainedPath(root, directory))
  return files
}

export async function hashDirectory(directory: string, allowedRoot?: string): Promise<string> {
  const realDirectory = await realpath(directory)
  const realRoot = allowedRoot ? await realpath(allowedRoot) : realDirectory
  assertContainedPath(realRoot, realDirectory, `Directory ${directory}`)
  const files = await collectFiles(realDirectory, realRoot)
  const hash = createHash('sha256')
  for (const file of files) {
    hash.update(file.relativePath)
    hash.update('\0')
    hash.update(await readContainedFile(file.snapshot))
    hash.update('\0')
  }
  for (const file of files) await verifySnapshot(file.snapshot)
  return `sha256:${hash.digest('hex')}`
}

function isNativeProjectFile(platform: NitroPlatform, path: string): boolean {
  const name = basename(path)
  if (SECRET_OR_LOCAL_NATIVE_FILES.has(name)) return false
  if (/(?:secret|credential|service-account|google-service|keystore|signing)/i.test(name)) return false
  if (/\.(?:keystore|jks|p12|pem|p8|mobileprovision|provisionprofile|xcuserstate|ipa|aab|apk|jar|class|dex|so|hbc|map)$/i.test(name)) {
    return false
  }
  if (platform === 'ios') return IOS_NATIVE_FILENAMES.has(name) || IOS_NATIVE_EXTENSIONS.has(extname(name).toLowerCase())
  return ANDROID_NATIVE_FILENAMES.has(name) || ANDROID_NATIVE_EXTENSIONS.has(extname(name).toLowerCase())
}

function sanitizedNativeConfiguration(path: string, contents: Buffer): Buffer {
  const name = basename(path)
  const extension = extname(name).toLowerCase()
  const isGradleFile = extension === '.gradle' || extension === '.kts'
  if (name !== 'gradle.properties' && name !== 'project.pbxproj' && extension !== '.xcconfig' && !isGradleFile) {
    return contents
  }
  const lines = contents.toString('utf8').split(/\r?\n/)
  const sanitized = lines.filter((line) => {
    if (/^\s*(?:#|!|\/\/|\/\*)/.test(line)) return false
    const key = line.match(/^\s*([^#;!\s][^=:]*)\s*[=:]/)?.[1]?.trim() ?? ''
    if (/password|token|secret|credential|api.?key|signing|keystore|storefile/i.test(key)) return false
    if (name === 'gradle.properties' && /password|token|secret|credential|api.?key|signing|keystore/i.test(line)) return false
    if (isGradleFile && /signingConfig|storePassword|keyPassword|storeFile|keyAlias|keystore|password|token|secret|credential/i.test(line)) {
      return false
    }
    if (name === 'project.pbxproj' || extname(name) === '.xcconfig') {
      if (/^(?:CODE_SIGN|DEVELOPMENT_TEAM|PROVISIONING_PROFILE|EXPANDED_CODE_SIGN)/i.test(key)) return false
    }
    return true
  })
  return Buffer.from(sanitized.join('\n'), 'utf8')
}

/** Fingerprint app-owned native source/build configuration, excluding generated and machine-local files. */
export async function hashNativeProjectConfiguration(
  projectRoot: string,
  platform: NitroPlatform,
): Promise<string> {
  const realRoot = await realpath(projectRoot)
  const platformRoot = await realpath(join(realRoot, platform))
  assertContainedPath(realRoot, platformRoot, `${platform} native project`)
  const files = (await collectFiles(join(realRoot, platform), realRoot)).filter((file) => isNativeProjectFile(platform, file.relativePath))
  if (files.length === 0) throw new Error(`No native source or build configuration files were found under ${platformRoot}.`)

  const hash = createHash('sha256')
  hash.update(`ota-native-configuration-v1\0${platform}\0`)
  for (const file of files) {
    hash.update(file.relativePath)
    hash.update('\0')
    hash.update(sanitizedNativeConfiguration(file.path, await readContainedFile(file.snapshot)))
    hash.update('\0')
  }
  for (const file of files) await verifySnapshot(file.snapshot)
  return `sha256:${hash.digest('hex')}`
}

export async function detectIosSigningDefaults(projectRoot: string): Promise<{
  teamIds: string[]
  applicationIdentifierPrefixes: string[]
}> {
  const realRoot = await realpath(projectRoot)
  const iosRoot = await realpath(join(realRoot, 'ios'))
  assertContainedPath(realRoot, iosRoot, 'iOS native project')
  const files = (await collectFiles(join(realRoot, 'ios'), realRoot)).filter(
    (file) => file.relativePath.endsWith('.pbxproj') || file.relativePath.endsWith('.xcconfig'),
  )
  const teamIds = new Set<string>()
  const prefixes = new Set<string>()
  for (const file of files) {
    const contents = (await readContainedFile(file.snapshot)).toString('utf8')
    for (const match of contents.matchAll(/DEVELOPMENT_TEAM\s*=\s*"?([A-Z0-9]{10})"?\s*;/g)) teamIds.add(match[1] as string)
    for (const match of contents.matchAll(/(?:APPLICATION_IDENTIFIER_PREFIX|APP_IDENTIFIER_PREFIX)\s*=\s*"?([A-Z0-9.]+)"?\s*;/g)) {
      prefixes.add(match[1] as string)
    }
  }
  for (const file of files) await verifySnapshot(file.snapshot)
  return {
    teamIds: [...teamIds].sort(),
    applicationIdentifierPrefixes: [...prefixes].sort(),
  }
}

async function readPatches(projectRoot: string): Promise<PatchDescriptor[]> {
  const patchDirectory = join(projectRoot, 'patches')
  if (!existsSync(patchDirectory)) return []
  const realRoot = await realpath(projectRoot)
  const realPatchDirectory = await realpath(patchDirectory)
  assertContainedPath(realRoot, realPatchDirectory, 'Patches directory')
  const files = await collectFiles(patchDirectory, realRoot)
  const patches: PatchDescriptor[] = []
  for (const file of files) {
    const digest = createHash('sha256').update(await readContainedFile(file.snapshot)).digest('hex')
    patches.push({
      path: relative(realRoot, file.path).split(sep).join('/'),
      sha256: `sha256:${digest}`,
    })
  }
  for (const file of files) await verifySnapshot(file.snapshot)
  return patches.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0)
}

async function readNativeModules(projectRoot: string, platform: NitroPlatform): Promise<NativeModuleDescriptor[]> {
  const platformManifest = join(projectRoot, '.nitro', platform, 'packages.json')
  const candidates = [
    platformManifest,
    join(projectRoot, '.nitro', 'android', 'packages.json'),
    join(projectRoot, '.nitro', 'ios', 'packages.json'),
  ]
  const manifestPath = candidates.find((candidate) => existsSync(candidate))
  if (manifestPath === undefined) {
    throw new Error(
      `NitroUI native module inventory is missing. Run "bun run nitro-ui prepare" or generate .nitro/${platform}/packages.json before building OTA artifacts.`,
    )
  }

  const realRoot = await realpath(projectRoot)
  const realManifestPath = await realpath(manifestPath)
  assertContainedPath(realRoot, realManifestPath, 'Native module inventory')
  const manifest = JSON.parse((await readFileWithin(realRoot, manifestPath)).toString('utf8')) as NativePackagesManifest
  if (manifest.projectRoot && await realpath(manifest.projectRoot) !== realRoot) {
    throw new Error(`The native module inventory at ${manifestPath} belongs to another project root.`)
  }
  if (!Array.isArray(manifest.modules)) {
    throw new Error(`The native module inventory at ${manifestPath} has no modules array.`)
  }

  const modules: NativeModuleDescriptor[] = []
  for (const module of manifest.modules) {
    if (typeof module.name !== 'string' || typeof module.directory !== 'string') {
      throw new Error(`The native module inventory at ${manifestPath} contains an incomplete module entry.`)
    }
    const declaredDirectory = isAbsolute(module.directory) ? resolve(module.directory) : resolve(projectRoot, module.directory)
    const directory = await realpath(declaredDirectory)
    assertContainedPath(realRoot, directory, `Native module ${module.name}`)
    const packageJsonPath = join(directory, 'package.json')
    if (!existsSync(packageJsonPath)) {
      throw new Error(`Native module ${module.name} has no package.json at ${directory}.`)
    }
    const realPackageJsonPath = await realpath(packageJsonPath)
    assertContainedPath(directory, realPackageJsonPath, `Native module ${module.name} package.json`)
    const packageJson = JSON.parse((await readFileWithin(realRoot, packageJsonPath)).toString('utf8')) as PackageJson
    modules.push({
      name: module.name,
      packageName: typeof packageJson.name === 'string' ? packageJson.name : (module.wrapper ?? module.name),
      version: typeof packageJson.version === 'string' ? packageJson.version : 'workspace',
      sourceSha256: await hashDirectory(directory, realRoot),
    })
  }

  modules.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0)
  for (let index = 1; index < modules.length; index += 1) {
    if (modules[index - 1]?.name === modules[index]?.name) {
      throw new Error(`Duplicate native module name: ${modules[index]?.name}.`)
    }
  }
  return modules
}

export async function inspectNitroProject(
  projectRootInput: string,
  platform: NitroPlatform,
  reactCompilerOverride?: boolean,
  entryOverride?: string,
): Promise<ProjectBuildInputs> {
  const projectRoot = await realpath(resolve(projectRootInput))
  const appPackagePath = join(projectRoot, 'package.json')
  const appConfigPath = join(projectRoot, 'app.json')
  const lockfilePath = [join(projectRoot, 'bun.lock'), join(projectRoot, 'bun.lockb')].find((path) => existsSync(path))
  if (!existsSync(appPackagePath) || !existsSync(appConfigPath)) {
    throw new Error(`Expected package.json and app.json in NitroUI project root ${projectRoot}.`)
  }
  if (lockfilePath === undefined) {
    throw new Error('A Bun lockfile (bun.lock or bun.lockb) is required for a reproducible NitroUI release build.')
  }
  if (!process.versions.bun) {
    throw new Error('NitroUI release bundling must run under Bun; Node.js alone cannot execute nitro-ui-bundler/release.')
  }

  const realAppPackagePath = await realpath(appPackagePath)
  const realAppConfigPath = await realpath(appConfigPath)
  assertContainedPath(projectRoot, realAppPackagePath, 'Application package.json')
  assertContainedPath(projectRoot, realAppConfigPath, 'Application app.json')
  const appPackage = JSON.parse((await readFileWithin(projectRoot, appPackagePath)).toString('utf8')) as PackageJson
  const appConfig = JSON.parse((await readFileWithin(projectRoot, appConfigPath)).toString('utf8')) as { entry?: string; reactCompiler?: boolean }
  const declaredEntry = resolve(projectRoot, entryOverride ?? appConfig.entry ?? 'src/index.tsx')
  if (!existsSync(declaredEntry)) throw new Error(`NitroUI application entry does not exist: ${declaredEntry}`)
  const entry = await realpath(declaredEntry)
  assertContainedPath(projectRoot, entry, 'Application entry')
  const reactCompiler = reactCompilerOverride ?? appConfig.reactCompiler ?? true

  const appRequire = createRequire(realAppPackagePath)
  const cliPackage = packageInfo(appRequire, 'nitro-ui-cli')
  const cliRequire = createRequire(cliPackage.path)
  const bundlerPackage = packageInfo(cliRequire, 'nitro-ui-bundler')
  const hermesPackage = packageInfo(cliRequire, 'nitro-hermes')

  if (cliPackage.json.version !== SUPPORTED_NITRO_UI_CLI_VERSION) {
    throw new Error(`Unsupported nitro-ui-cli ${cliPackage.json.version}; audited version is ${SUPPORTED_NITRO_UI_CLI_VERSION}.`)
  }
  if (bundlerPackage.json.version !== SUPPORTED_NITRO_UI_BUNDLER_VERSION) {
    throw new Error(`Unsupported nitro-ui-bundler ${bundlerPackage.json.version}; audited version is ${SUPPORTED_NITRO_UI_BUNDLER_VERSION}.`)
  }
  if (hermesPackage.json.version !== SUPPORTED_NITRO_HERMES_PACKAGE_VERSION) {
    throw new Error(`Unsupported nitro-hermes ${hermesPackage.json.version}; audited version is ${SUPPORTED_NITRO_HERMES_PACKAGE_VERSION}.`)
  }

  const releasePath = cliRequire.resolve('nitro-ui-bundler/release')
  const hermesModulePath = cliRequire.resolve('nitro-hermes')
  const releaseModule = (await import(pathToFileURL(releasePath).href)) as {
    bundleStaticFramework?: NitroToolchain['bundleStaticFramework']
  }
  const hermesModule = (await import(pathToFileURL(hermesModulePath).href)) as {
    hermescPath?: string
    shermesPath?: string
  }
  if (typeof releaseModule.bundleStaticFramework !== 'function') {
    throw new Error('Installed nitro-ui-bundler/release does not export bundleStaticFramework().')
  }
  if (typeof hermesModule.hermescPath !== 'string' || typeof hermesModule.shermesPath !== 'string') {
    throw new Error('Installed nitro-hermes does not expose hermescPath and shermesPath.')
  }

  const packageVersion = (name: string, resolver: NodeRequire = cliRequire) => packageInfo(resolver, name).json.version as string
  const versions = {
    cliVersion: cliPackage.json.version as string,
    bundlerVersion: bundlerPackage.json.version as string,
    coreVersion: packageVersion('nitro-core'),
    runtimeVersion: packageVersion('nitro-ui-runtime'),
    rendererVersion: packageVersion('nitro-ui-renderer'),
    navigationVersion: packageVersion('nitro-ui-navigation'),
    layoutVersion: packageVersion('nitro-ui-layout'),
    layoutProviderVersion: packageVersion('nitro-ui-layout-starlight'),
    networkingVersion: packageVersion('nitro-networking'),
    hermesPackageVersion: hermesPackage.json.version as string,
    reactVersion: packageVersion('react', appRequire),
  }

  const realLockfilePath = await realpath(lockfilePath)
  assertContainedPath(projectRoot, realLockfilePath, 'Bun lockfile')
  const lockfileSha256 = `sha256:${createHash('sha256').update(await readFileWithin(projectRoot, lockfilePath)).digest('hex')}`
  return {
    entry,
    reactCompiler,
    packageManager: typeof appPackage.packageManager === 'string' ? appPackage.packageManager : 'bun',
    bunVersion: process.versions.bun,
    lockfileSha256,
    patches: await readPatches(projectRoot),
    nativeModules: await readNativeModules(projectRoot, platform),
    toolchain: {
      bundleStaticFramework: releaseModule.bundleStaticFramework,
      hermescPath: hermesModule.hermescPath,
      shermesPath: hermesModule.shermesPath,
      versions,
    },
  }
}
