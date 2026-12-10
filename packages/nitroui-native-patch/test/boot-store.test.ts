import { createHash } from "node:crypto"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, symlinkSync, realpathSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { packageRoot, preparePatchedRuntime, runtimeRoot } from "./helpers"

const fingerprint = "sha256:" + "a".repeat(64)
const newFingerprint = "sha256:" + "b".repeat(64)
const javaAvailable = ["java", "javac"].every(command => spawnSync(command, ["-version"]).status === 0)
const swiftAvailable = process.platform === "darwin" && spawnSync("swiftc", ["--version"]).status === 0

for (const platform of ["swift", "java"] as const) {
  if (!runtimeRoot || !(platform === "swift" ? swiftAvailable : javaAvailable)) {
    test.skip(`${platform}: real native boot store tests require installed NitroUI 0.3.0 and the native toolchain`, () => {})
    continue
  }
  describe(`${platform}: native boot store`, () => {
    let fixture: ReturnType<typeof preparePatchedRuntime>
    let temporary: string
    let command: string[]

    beforeAll(() => {
      fixture = preparePatchedRuntime()
      temporary = mkdtempSync(join(tmpdir(), "ota-native-store-"))
      if (platform === "swift") {
        const source = join(fixture.root, "Sources/NitroUIRuntime")
        const output = join(temporary, "boot-harness")
        compile("swiftc", [
          join(source, "NitroBundleResolver.swift"), join(source, "NitroBundlePathResolver.swift"), join(source, "NitroOTABootStore.swift"),
          join(source, "NitroOTABootResolver.swift"), join(packageRoot, "test/harness/SwiftBootStoreHarness.swift"),
          "-o", output,
        ])
        command = [output]
      } else {
        const source = join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime")
        compile("javac", [
          "-d", temporary, join(source, "NitroOTABootStore.java"), join(source, "NitroOTABootResolver.java"),
          join(packageRoot, "test/harness/JavaBootStoreHarness.java"),
        ])
        command = ["java", "-cp", temporary, "com.margelo.nitroui.runtime.JavaBootStoreHarness"]
      }
    }, 90000)
    afterAll(() => {
      fixture?.cleanup()
      if (temporary) rmSync(temporary, { recursive: true, force: true })
    })

    function run(root: string, action: string, args: string[] = [], expected = 0, fp = fingerprint) {
      const result = spawnSync(command[0]!, [...command.slice(1), root, fp, action, ...args], {
        encoding: "utf8", timeout: 15000,
      })
      if (result.status !== expected) throw new Error(`${action}: expected ${expected}, got ${result.status}\n${result.stdout}\n${result.stderr}`)
      return result.stdout.trim()
    }
    function freshRoot() {
      const parent = mkdtempSync(join(temporary, "case-"))
      const root = join(realpathSync(parent), "ota")
      mkdirSync(root)
      return root
    }
    function artifact(root: string, id: string, contents: string) {
      const bytes = Buffer.from(contents)
      const hex = createHash("sha256").update(bytes).digest("hex")
      const path = join(root, "releases", hex, "main.hbc")
      mkdirSync(dirname(path), { recursive: true })
      writeFileSync(path, bytes)
      return { id, path, args: [id, "sha256:" + hex, String(bytes.length)] }
    }
    function stage(root: string, r: ReturnType<typeof artifact>) {
      expect(run(root, "stage", r.args)).toBe("staged")
      expect(run(root, "activate", [r.id])).toBe("scheduled")
    }

    test("staging and activation do not change the current process; first root promotes, later boot is active", () => {
      const root = freshRoot()
      const one = artifact(root, "release-1", "first")
      expect(run(root, "stage-after-boot", one.args)).toBe("embedded")
      expect(run(root, "resolver-confirm")).toBe("release-1 pending")
      expect(run(root, "boot")).toBe("release-1 active")
    }, 30000)

    test("real process kill before confirmation recovers and rejects retry; a concurrent process cannot consume the attempt", async () => {
      const root = freshRoot()
      const one = artifact(root, "release-1", "one")
      const two = artifact(root, "release-2", "two")
      stage(root, one)
      expect(run(root, "confirm")).toBe("release-1 pending")
      stage(root, two)
      const holder = Bun.spawn([...command, root, fingerprint, "hold"], {
        stdin: "pipe", stdout: "pipe", stderr: "pipe",
      })
      try {
        const reader = holder.stdout.getReader()
        let output = ""
        const deadline = setTimeout(() => holder.kill("SIGKILL"), 10000)
        try {
          while (!output.includes("READY\n")) {
            const result = await reader.read()
            if (result.done) throw new Error("boot holder exited before acquiring lease")
            output += new TextDecoder().decode(result.value)
          }
        } finally { clearTimeout(deadline); reader.releaseLock() }
        expect(run(root, "boot", [], 1)).toBe("")
        holder.kill("SIGKILL")
        await holder.exited
        expect(run(root, "boot")).toBe("release-1 active")
        expect(run(root, "stage", two.args, 1)).toBe("")
      } finally {
        if (holder.exitCode === null) holder.kill("SIGKILL")
        await holder.exited
      }
    }, 30000)

    test("rejects mismatched confirmation, native rejection and rolls back confirmed releases", () => {
      const root = freshRoot()
      const one = artifact(root, "release-1", "one")
      const two = artifact(root, "release-2", "two")
      const three = artifact(root, "release-3", "three")
      const four = artifact(root, "release-4", "four")
      stage(root, one)
      expect(run(root, "confirm")).toBe("release-1 pending")
      stage(root, two)
      expect(run(root, "wrong-confirm", [], 1)).toBe("")
      expect(run(root, "boot")).toBe("release-1 active")
      stage(root, three)
      expect(run(root, "resolver-reject")).toBe("release-3 pending")
      expect(run(root, "boot")).toBe("release-1 active")
      stage(root, four)
      expect(run(root, "confirm")).toBe("release-4 pending")
      expect(run(root, "rollback")).toBe("rolled-back")
      expect(run(root, "boot")).toBe("release-1 active")
    }, 30000)

    test("revalidates staged and active content, rejects symlinks, and ignores incompatible native runtime", () => {
      const root = freshRoot()
      const one = artifact(root, "release-1", "original")
      const two = artifact(root, "release-2", "second")
      stage(root, one)
      expect(run(root, "confirm")).toBe("release-1 pending")
      stage(root, two)
      writeFileSync(two.path, "tamper")
      expect(run(root, "boot")).toBe("release-1 active")
      const linked = artifact(root, "linked", "link-content")
      const target = join(dirname(root), "outside.hbc")
      writeFileSync(target, "link-content")
      rmSync(linked.path)
      symlinkSync(target, linked.path)
      expect(run(root, "stage", linked.args, 1)).toBe("")
      writeFileSync(one.path, "modified")
      expect(run(root, "boot")).toBe("embedded")
      const three = artifact(root, "release-3", "third")
      stage(root, three)
      expect(run(root, "boot", [], 0, newFingerprint)).toBe("embedded")
    }, 30000)

    test("corrupt journal is not overwritten or used to boot OTA", () => {
      const root = freshRoot()
      const journal = join(root, platform === "swift" ? "boot-state-v1.json" : "boot-state-v1.txt")
      writeFileSync(journal, "not a valid journal")
      expect(run(root, "boot", [], 1)).toBe("")
    }, 30000)

    test("a reload does not re-evaluate a release rolled back through a separate store", () => {
      const root = freshRoot()
      const one = artifact(root, "release-1", "first")
      stage(root, one)
      expect(run(root, "confirm")).toBe("release-1 pending")
      expect(run(root, "external-rollback")).toBe("embedded")
      expect(run(root, "boot")).toBe("embedded")
    }, 30000)
  })
}

function compile(binary: string, args: string[]) {
  const result = spawnSync(binary, args, { encoding: "utf8", timeout: 80000 })
  if (result.status !== 0) throw new Error(`${binary} failed: ${result.stdout}\n${result.stderr}`)
}
