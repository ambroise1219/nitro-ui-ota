import { createHash } from "node:crypto"
import { spawnSync } from "node:child_process"
import { copyFileSync, mkdirSync, readFileSync, rmSync, mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

export const runtimeRoot = process.env.NITRO_UI_RUNTIME_ROOT
export const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..")
export const patchFile = join(packageRoot, "patches", "nitro-ui-runtime@0.3.0.patch")
const sourceManifest = JSON.parse(readFileSync(join(packageRoot, "nitro-ui-runtime-0.3.0.sources.json"), "utf8")) as {
  package: string
  version: string
  sourceFiles: Record<string, string>
}

export function preparePatchedRuntime(): { root: string; cleanup: () => void } {
  if (!runtimeRoot) throw new Error("Set NITRO_UI_RUNTIME_ROOT to the installed nitro-ui-runtime package directory.")

  const packageJson = JSON.parse(readFileSync(join(runtimeRoot, "package.json"), "utf8")) as { name?: string; version?: string }
  if (packageJson.name !== sourceManifest.package || packageJson.version !== sourceManifest.version) {
    throw new Error(`Expected ${sourceManifest.package}@${sourceManifest.version}; found ${packageJson.name}@${packageJson.version}.`)
  }

  if (!readFileSync(patchFile, "utf8").startsWith("diff --git ")) throw new Error("Native patch is empty or invalid.")

  const fixtureRoot = mkdtempSync(join(tmpdir(), "ota-nitro-ui-runtime-0.3.0-"))
  try {
    for (const [relativePath, expectedHash] of Object.entries(sourceManifest.sourceFiles)) {
      const sourcePath = join(runtimeRoot, relativePath)
      const actualHash = createHash("sha256").update(readFileSync(sourcePath)).digest("hex")
      if (actualHash !== expectedHash) {
        throw new Error(`NitroUI 0.3.0 source drift at ${relativePath}: expected ${expectedHash}, found ${actualHash}.`)
      }
      const destinationPath = join(fixtureRoot, relativePath)
      mkdirSync(dirname(destinationPath), { recursive: true })
      copyFileSync(sourcePath, destinationPath)
    }

    const applied = spawnSync("patch", ["--batch", "--forward", "-p1", "-i", patchFile], {
      cwd: fixtureRoot,
      encoding: "utf8",
    })
    if (applied.status !== 0) {
      throw new Error(`NitroUI patch did not apply cleanly.\n${applied.stdout}\n${applied.stderr}`)
    }

    return { root: fixtureRoot, cleanup: () => rmSync(fixtureRoot, { recursive: true, force: true }) }
  } catch (error) {
    rmSync(fixtureRoot, { recursive: true, force: true })
    throw error
  }
}

export function runBinary(command: string, args: string[], cwd: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" })
  if (result.status !== 0) {
    throw new Error(`${command} failed (${result.status ?? result.signal}).\n${result.stdout}\n${result.stderr}`)
  }
  return result.stdout.trim()
}
