import { readFile } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  HERMES_COMPILER_FLAGS,
  SHERMES_COMPILER_FLAGS,
  SUPPORTED_HBC_BYTECODE_VERSION,
  SUPPORTED_HERMES_COMPILER_VERSION,
  SUPPORTED_SHERMES_VERSION,
} from './constants'

const HBC_MAGIC = 0x1f1903c103bc1fc6n
const FRAMEWORK_GUARD_MESSAGE = 'Rebuild the app and its bytecode with the same native framework.'
const FRAMEWORK_GUARD_PATTERN = /LoadConstString\s+\w+,\s+"([0-9a-f]{12,})"\.\.\.\s*\r?\n\s*JStrictNotEqual[\s\S]{0,1000}?LoadConstString\s+\w+,\s+"Rebuild the app/g

export interface HbcHeader {
  version: number
}

export interface HermesBuildMetadata {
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

function runTool(executable: string, args: string[]): string {
  const result = spawnSync(executable, args, {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  })
  if (result.error) throw new Error(`Could not execute ${executable}: ${result.error.message}`)
  if (result.status !== 0) {
    throw new Error(`${executable} ${args.join(' ')} exited with status ${result.status ?? 'unknown'}.`)
  }
  return `${result.stdout ?? ''}\n${result.stderr ?? ''}`
}

export function readHbcHeader(bytecode: Uint8Array): HbcHeader {
  const bytes = Buffer.from(bytecode)
  if (bytes.byteLength < 12) throw new Error('Hermes bundle is too small to contain an HBC header.')
  if (bytes.readBigUInt64LE(0) !== HBC_MAGIC) {
    throw new Error('The generated app bundle is not Hermes HBC bytecode.')
  }
  return { version: bytes.readUInt32LE(8) }
}

/**
 * NitroUI 0.3.0 does not return framework.id from bundleStaticFramework().
 * Its HBC startup guard embeds the same SHA-256 value. This parser is pinned to
 * the audited Hermes disassembler format and intentionally fails closed.
 */
export function extractFrameworkIdFromHbc(disassembly: string, bytecode: Uint8Array): string {
  if (!disassembly.includes(FRAMEWORK_GUARD_MESSAGE)) {
    throw new Error('Hermes disassembly does not contain NitroUI’s Static Hermes framework guard.')
  }
  const guards = [...disassembly.matchAll(FRAMEWORK_GUARD_PATTERN)]
  if (guards.length !== 1) {
    throw new Error(`Expected one recognized NitroUI framework guard; found ${guards.length}.`)
  }

  const prefix = guards[0]?.[1]
  if (typeof prefix !== 'string' || prefix.length < 12) {
    throw new Error('The NitroUI framework guard did not contain a usable framework ID prefix.')
  }

  const bytes = Buffer.from(bytecode)
  const matches = new Set<string>()
  let offset = -1
  while ((offset = bytes.indexOf(prefix, offset + 1, 'ascii')) !== -1) {
    const candidate = bytes.subarray(offset, offset + 64).toString('ascii')
    if (/^[0-9a-f]{64}$/.test(candidate)) matches.add(candidate)
  }
  if (matches.size !== 1) {
    throw new Error(`Could not prove one Static Hermes framework ID from the HBC guard; found ${matches.size} candidates.`)
  }
  return `sha256:${[...matches][0]}`
}

function hashFileContents(contents: Uint8Array): string {
  return `sha256:${createHash('sha256').update(contents).digest('hex')}`
}

export async function inspectHermesBuild(
  bytecodePath: string,
  frameworkSourcePath: string,
  hermescPath: string,
  shermesPath: string,
): Promise<HermesBuildMetadata> {
  const [bytecode, frameworkSource] = await Promise.all([
    readFile(bytecodePath),
    readFile(frameworkSourcePath),
  ])
  const header = readHbcHeader(bytecode)
  const hermescVersionOutput = runTool(hermescPath, ['-version'])
  const hermescVersion = hermescVersionOutput.match(/Hermes release version:\s*([^\s]+)/)?.[1]
  const compilerBytecodeVersion = Number(hermescVersionOutput.match(/HBC bytecode version:\s*(\d+)/)?.[1])
  if (hermescVersion !== SUPPORTED_HERMES_COMPILER_VERSION) {
    throw new Error(
      `Unsupported Hermes compiler ${hermescVersion ?? 'unknown'}; audited version is ${SUPPORTED_HERMES_COMPILER_VERSION}.`,
    )
  }
  if (!Number.isInteger(compilerBytecodeVersion) || compilerBytecodeVersion !== SUPPORTED_HBC_BYTECODE_VERSION) {
    throw new Error(`Unsupported Hermes HBC version ${compilerBytecodeVersion}; audited version is ${SUPPORTED_HBC_BYTECODE_VERSION}.`)
  }
  if (header.version !== compilerBytecodeVersion) {
    throw new Error(`HBC header version ${header.version} does not match compiler version ${compilerBytecodeVersion}.`)
  }

  const shermesVersionOutput = runTool(shermesPath, ['-version'])
  const staticCompilerVersion = shermesVersionOutput.match(/Static Hermes JS Compiler v[^\s]+/)?.[0]
  if (staticCompilerVersion !== SUPPORTED_SHERMES_VERSION) {
    throw new Error(
      `Unsupported Static Hermes compiler ${staticCompilerVersion ?? 'unknown'}; audited output is ${SUPPORTED_SHERMES_VERSION}.`,
    )
  }

  const disassembly = runTool(hermescPath, ['-dump-bytecode', bytecodePath])
  const frameworkId = extractFrameworkIdFromHbc(disassembly, bytecode)

  return {
    frameworkId,
    frameworkSourceSha256: hashFileContents(frameworkSource),
    compilerVersion: hermescVersion,
    compilerSha256: hashFileContents(await readFile(hermescPath)),
    bytecodeVersion: header.version,
    compilerFlags: [...HERMES_COMPILER_FLAGS],
    staticCompilerVersion,
    staticCompilerSha256: hashFileContents(await readFile(shermesPath)),
    staticCompilerFlags: [...SHERMES_COMPILER_FLAGS],
  }
}
