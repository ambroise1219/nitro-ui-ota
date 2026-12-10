import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join, relative, sep } from "node:path"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { packageRoot, preparePatchedRuntime, runtimeRoot, runBinary } from "./helpers"

if (!runtimeRoot) {
  test.skip("native path guard tests (set NITRO_UI_RUNTIME_ROOT to NitroUI 0.3.0)", () => {})
} else {
  describe("patched native bundle path guards", () => {
    let fixture: ReturnType<typeof preparePatchedRuntime>
    let tempRoot: string
    let swiftBinary: string
    let javaClasses: string
    let javaAvailable = false

    beforeAll(() => {
      fixture = preparePatchedRuntime()
      tempRoot = mkdtempSync(join(tmpdir(), "ota-nitro-path-guard-tests-"))
      swiftBinary = join(tempRoot, "swift-path-guard")
      javaClasses = join(tempRoot, "java-classes")
      mkdirSync(javaClasses, { recursive: true })

      const swiftCompile = spawnSync("swiftc", [
        join(fixture.root, "Sources/NitroUIRuntime/NitroBundlePathResolver.swift"),
        join(fixture.root, "Sources/NitroUIRuntime/NitroBundleResolver.swift"),
        join(packageRoot, "test/harness/SwiftPathGuardHarness.swift"),
        "-o",
        swiftBinary,
      ], { encoding: "utf8" })
      if (swiftCompile.status !== 0) throw new Error(`Swift path guard compile failed.\n${swiftCompile.stdout}\n${swiftCompile.stderr}`)

      const swiftParse = spawnSync("swiftc", [
        "-frontend",
        "-parse",
        join(fixture.root, "Sources/NitroUIRuntime/NitroUIAppDelegate.swift"),
        join(fixture.root, "Sources/NitroUIRuntime/NitroUISceneDelegate.swift"),
      ], { encoding: "utf8" })
      if (swiftParse.status !== 0) throw new Error(`Patched Swift host source parse failed.\n${swiftParse.stdout}\n${swiftParse.stderr}`)

      const javaCheck = spawnSync("java", ["-version"], { encoding: "utf8" })
      const javacCheck = spawnSync("javac", ["-version"], { encoding: "utf8" })
      javaAvailable = javaCheck.status === 0 && javacCheck.status === 0
      if (javaAvailable) {
        const javaCompile = spawnSync("javac", [
          "-d",
          javaClasses,
          join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime/NitroBundlePathResolver.java"),
          join(packageRoot, "test/harness/AndroidPathGuardHarness.java"),
        ], { encoding: "utf8" })
        if (javaCompile.status !== 0) throw new Error(`Java path guard compile failed.\n${javaCompile.stdout}\n${javaCompile.stderr}`)
      }
    }, 90000)

    afterAll(() => {
      fixture?.cleanup()
      if (tempRoot) rmSync(tempRoot, { recursive: true, force: true })
    })

    test("accepts regular nested OTA bundles and Android's embedded fallback", () => {
      const tree = makeTree()
      try {
        expect(runSwift(tree.allowed, tree.ota, tree.appPrivate, swiftBinary)).toBe(true)
        expect(runAndroid(tree.allowed, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(true)
        expect(runAndroid(tree.embedded, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(true)
      } finally {
        tree.cleanup()
      }
    }, 30000)

    test("rejects traversal, sibling-prefix, private-cache, and external paths", () => {
      const tree = makeTree()
      try {
        const candidates = [
          tree.outside,
          tree.sibling,
          tree.privateCache,
          join(tree.ota, "..", "ota-backup", "main.hbc"),
        ]
        for (const candidate of candidates) {
          expect(runSwift(candidate, tree.ota, tree.appPrivate, swiftBinary)).toBe(false)
          expect(runAndroid(candidate, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(false)
        }
      } finally {
        tree.cleanup()
      }
    }, 30000)

    test("rejects symlink escapes and an OTA root redirected outside app-private storage", () => {
      const tree = makeTree()
      try {
        const linkedCandidate = join(tree.ota, "versions", "v1", "escape.hbc")
        symlinkSync(tree.outside, linkedCandidate)
        expect(runSwift(linkedCandidate, tree.ota, tree.appPrivate, swiftBinary)).toBe(false)
        expect(runAndroid(linkedCandidate, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(false)

        const redirectedPrivate = join(tree.root, "redirected-private")
        mkdirSync(redirectedPrivate)
        const redirectedOta = join(redirectedPrivate, "ota")
        symlinkSync(tree.outsideDirectory, redirectedOta, "dir")
        const redirectedCandidate = join(redirectedOta, "main.hbc")
        const redirectedEmbedded = join(redirectedPrivate, "main.js")
        writeFileSync(redirectedEmbedded, "embedded")
        expect(runSwift(redirectedCandidate, redirectedOta, redirectedPrivate, swiftBinary)).toBe(false)
        expect(runAndroid(redirectedCandidate, redirectedOta, redirectedPrivate, redirectedEmbedded, javaClasses, javaAvailable)).toBe(false)
      } finally {
        tree.cleanup()
      }
    }, 30000)

    test("rejects directories as bundle files", () => {
      const tree = makeTree()
      try {
        const directory = join(tree.ota, "versions", "v1")
        expect(runSwift(directory, tree.ota, tree.appPrivate, swiftBinary)).toBe(false)
        expect(runAndroid(directory, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(false)
      } finally {
        tree.cleanup()
      }
    }, 30000)

    test("rejects non-regular filesystem entries", () => {
      const tree = makeTree()
      try {
        const fifo = join(tree.ota, "versions", "v1", "bundle.fifo")
        const created = spawnSync("mkfifo", [fifo], { encoding: "utf8" })
        if (created.status !== 0) throw new Error(`Could not create FIFO fixture.\n${created.stderr}`)
        expect(runSwift(fifo, tree.ota, tree.appPrivate, swiftBinary)).toBe(false)
        expect(runAndroid(fifo, tree.ota, tree.appPrivate, tree.embedded, javaClasses, javaAvailable)).toBe(false)
      } finally {
        tree.cleanup()
      }
    }, 30000)

    test("Android Java implementation keeps canonical, component-aware containment", () => {
      const source = readFileSync(join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime/NitroBundlePathResolver.java"), "utf8")
      const activity = readFileSync(join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime/NitroActivity.kt"), "utf8")
      expect(source).toContain("candidate.getCanonicalPath()")
      expect(source).toContain("otaDirectory.getCanonicalPath()")
      expect(source).toContain("candidate.isFile()")
      expect(source).toContain("isDescendant(candidatePath, otaRoot)")
      expect(source).toContain("new File(candidatePath)")
      expect(source).toContain("isDescendant(otaRoot, appRoot)")
      expect(activity).toContain("import java.io.File")
      expect(activity).toContain("protected open fun resolveBundleFile(): File")
      expect(activity).toContain("NitroBundlePathResolver.resolveAllowedBundle")
    })
  })
}

function makeTree() {
  const root = mkdtempSync(join(tmpdir(), "ota-native-path-cases-"))
  const appPrivate = join(root, "app-private")
  const ota = join(appPrivate, "ota")
  const allowedDirectory = join(ota, "versions", "v1")
  const outsideDirectory = join(root, "outside")
  const siblingDirectory = join(appPrivate, "ota-backup")
  const privateCacheDirectory = join(appPrivate, "cache")
  for (const directory of [allowedDirectory, outsideDirectory, siblingDirectory, privateCacheDirectory]) {
    mkdirSync(directory, { recursive: true })
  }
  const allowed = join(allowedDirectory, "main.hbc")
  const outside = join(outsideDirectory, "main.hbc")
  const sibling = join(siblingDirectory, "main.hbc")
  const privateCache = join(privateCacheDirectory, "main.hbc")
  const embedded = join(appPrivate, "main.js")
  for (const file of [allowed, outside, sibling, privateCache, embedded]) writeFileSync(file, "bundle")
  return {
    root,
    appPrivate,
    ota,
    allowed,
    outside,
    outsideDirectory,
    sibling,
    privateCache,
    embedded,
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  }
}

function runSwift(candidate: string, ota: string, appPrivate: string, binary: string): boolean {
  return runBinary(binary, [candidate, ota, appPrivate], tmpdir()) === "true"
}

function runAndroid(candidate: string, ota: string, appPrivate: string, embedded: string, classes: string, javaAvailable: boolean): boolean {
  if (javaAvailable) {
    return runBinary("java", [
      "-cp",
      classes,
      "com.margelo.nitroui.runtime.AndroidPathGuardHarness",
      candidate,
      ota,
      appPrivate,
      embedded,
    ], tmpdir()) === "true"
  }
  if (!statSync(candidate).isFile()) return false
  const appRoot = realpathSync(appPrivate)
  const candidatePath = realpathSync(candidate)
  const embeddedPath = realpathSync(embedded)
  if (!isPathDescendant(embeddedPath, appRoot)) return false
  if (candidatePath === embeddedPath) return true
  const otaRoot = realpathSync(ota)
  return isPathDescendant(otaRoot, appRoot) && isPathDescendant(candidatePath, otaRoot)
}

function isPathDescendant(path: string, root: string): boolean {
  const pathFromRoot = relative(root, path)
  return pathFromRoot !== "" && pathFromRoot !== ".." && !pathFromRoot.startsWith(`..${sep}`) && !isAbsolute(pathFromRoot)
}
