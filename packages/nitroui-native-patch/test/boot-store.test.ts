import { createHash, generateKeyPairSync, sign as rawSign } from "node:crypto"
import { canonicalizeJson, signPayload } from "../../security/src/index"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, symlinkSync, realpathSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { packageRoot, preparePatchedRuntime, runtimeRoot } from "./helpers"

const releaseKey = generateKeyPairSync("ed25519")
const deploymentKey = generateKeyPairSync("ed25519")
const keyEnv = {
  ...process.env,
  OTA_TEST_RELEASE_KEY: releaseKey.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  OTA_TEST_DEPLOYMENT_KEY: deploymentKey.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
}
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
          join(source, "NitroBundleResolver.swift"), join(source, "NitroBundlePathResolver.swift"), join(source, "NitroOTABootStore.swift"), join(source, "NitroOTAVerifier.swift"),
          join(source, "NitroOTABootResolver.swift"), join(packageRoot, "test/harness/SwiftBootStoreHarness.swift"),
          "-o", output,
        ])
        command = [output]
      } else {
        const source = join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime")
        compile("javac", [
          "-d", temporary, join(source, "NitroOTABootStore.java"), join(source, "NitroOTAVerifier.java"), join(source, "NitroOTABootResolver.java"),
          join(packageRoot, "test/harness/JavaBootStoreHarness.java"),
        ])
        command = ["java", "-cp", temporary, "com.margelo.nitroui.runtime.JavaBootStoreHarness"]
      }
    }, 90000)
    afterAll(() => {
      fixture?.cleanup()
      if (temporary) rmSync(temporary, { recursive: true, force: true })
    })

    const sequences = new Map<string, number>()
    function signedPair(args: string[], sequence: number, fp = fingerprint) {
      const [releaseId, digest, size] = args as [string, string, string]
      const hex = digest.slice(7)
      const applicationPublicId = "app_pub_0123456789abcdef"
      const nativePlatform = platform === "swift" ? "ios" : "android"
      const issuedAt = new Date(Date.now() - 60000).toISOString()
      const expiresAt = new Date(Date.now() + 3600000).toISOString()
      const release = {
        schemaVersion: 1, releaseId, application: { publicId: applicationPublicId, platform: nativePlatform },
        runtime: { fingerprint: fp, bundleFormat: "hermes-hbc-v1", frameworkId: "sha256:" + "c".repeat(64) },
        artifacts: [{ artifactId: digest, kind: "bundle", sha256: hex, size: Number(size),
          contentType: "application/octet-stream", path: "sha256/" + hex.slice(0, 2) + "/" + hex }],
        createdAt: issuedAt, source: { commit: "abc", buildId: "build-1" }, keyId: "release-key",
      }
      const deployment = {
        schemaVersion: 1, deploymentId: "dep_0123456789", applicationPublicId, platform: nativePlatform,
        environment: "production", channel: "stable", sequence, releaseId, runtimeFingerprint: fp,
        rollout: { id: "rollout_0123456789", percentage: 100, paused: false },
        policy: { distributionProfile: "internal", changeClass: "bug-fix" },
        issuedAt, expiresAt, keyId: "deployment-key",
      }
      return { release, deployment }
    }
    function encodePair(pair: ReturnType<typeof signedPair>) {
      const { release, deployment } = pair
      const r = signPayload(release, release.keyId, releaseKey.privateKey)
      const d = signPayload(deployment, deployment.keyId, deploymentKey.privateKey)
      return [release.releaseId, canonicalizeJson(release).toString("base64"), r.keyId, r.signature,
        canonicalizeJson(deployment).toString("base64"), d.keyId, d.signature]
    }
    function run(root: string, action: string, args: string[] = [], expected = 0, fp = fingerprint,
                 env: Record<string, string | undefined> = keyEnv) {
      if (action === "stage" || action === "stage-after-boot") {
        const sequence = (sequences.get(root) ?? 0) + 1
        sequences.set(root, sequence)
        args = encodePair(signedPair(args, sequence, fp))
      }
      const result = spawnSync(command[0]!, [...command.slice(1), root, fp, action, ...args], {
        encoding: "utf8", timeout: 15000, env,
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
      const one = artifact(root, "rel_release-1", "first")
      expect(run(root, "stage-after-boot", one.args)).toBe("embedded")
      expect(run(root, "resolver-confirm")).toBe("rel_release-1 pending")
      expect(run(root, "boot")).toBe("rel_release-1 active")
    }, 30000)

    test("real process kill before confirmation recovers and rejects retry; a concurrent process cannot consume the attempt", async () => {
      const root = freshRoot()
      const one = artifact(root, "rel_release-1", "one")
      const two = artifact(root, "rel_release-2", "two")
      stage(root, one)
      expect(run(root, "confirm")).toBe("rel_release-1 pending")
      stage(root, two)
      const holder = Bun.spawn([...command, root, fingerprint, "hold"], {
        stdin: "pipe", stdout: "pipe", stderr: "pipe", env: keyEnv,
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
        expect(run(root, "boot")).toBe("rel_release-1 active")
        expect(run(root, "stage", two.args, 1)).toBe("")
      } finally {
        if (holder.exitCode === null) holder.kill("SIGKILL")
        await holder.exited
      }
    }, 30000)

    test("rejects mismatched confirmation, native rejection and rolls back confirmed releases", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_release-1", "one")
      const two = artifact(root, "rel_release-2", "two")
      const three = artifact(root, "rel_release-3", "three")
      const four = artifact(root, "rel_release-4", "four")
      stage(root, one)
      expect(run(root, "confirm")).toBe("rel_release-1 pending")
      stage(root, two)
      expect(run(root, "wrong-confirm", [], 1)).toBe("")
      expect(run(root, "boot")).toBe("rel_release-1 active")
      stage(root, three)
      expect(run(root, "resolver-reject")).toBe("rel_release-3 pending")
      expect(run(root, "boot")).toBe("rel_release-1 active")
      stage(root, four)
      expect(run(root, "confirm")).toBe("rel_release-4 pending")
      expect(run(root, "rollback")).toBe("rolled-back")
      expect(run(root, "boot")).toBe("rel_release-1 active")
    }, 30000)

    test("revalidates staged and active content, rejects symlinks, and ignores incompatible native runtime", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_release-1", "original")
      const two = artifact(root, "rel_release-2", "second")
      stage(root, one)
      expect(run(root, "confirm")).toBe("rel_release-1 pending")
      stage(root, two)
      writeFileSync(two.path, "tamper")
      expect(run(root, "boot")).toBe("rel_release-1 active")
      const linked = artifact(root, "rel_linked-123", "link-content")
      const target = join(dirname(root), "outside.hbc")
      writeFileSync(target, "link-content")
      rmSync(linked.path)
      symlinkSync(target, linked.path)
      expect(run(root, "stage", linked.args, 1)).toBe("")
      writeFileSync(one.path, "modified")
      expect(run(root, "boot")).toBe("embedded")
      const three = artifact(root, "rel_release-3", "third")
      stage(root, three)
      expect(run(root, "boot", [], 0, newFingerprint)).toBe("embedded")
    }, 30000)

    test("corrupt journal is not overwritten or used to boot OTA", () => {
      const root = freshRoot()
      const journal = join(root, platform === "swift" ? "boot-state-v1.json" : "boot-state-v1.txt")
      writeFileSync(journal, "not a valid journal")
      expect(run(root, "boot", [], 1)).toBe("")
      expect(readFileSync(journal, "utf8")).toBe("not a valid journal")
    }, 30000)

    test("a reload does not re-evaluate a release rolled back through a separate store", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_release-1", "first")
      stage(root, one)
      expect(run(root, "confirm")).toBe("rel_release-1 pending")
      expect(run(root, "external-rollback")).toBe("embedded")
      expect(run(root, "boot")).toBe("embedded")
    }, 30000)
    test("both signatures are mandatory, role-specific, and bind their key IDs", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_signature-1", "signed")
      const valid = encodePair(signedPair(one.args, 1))
      function reject(index: number, replacement: string) {
        const bad = [...valid]
        bad[index] = replacement
        expect(run(root, "stage-raw", bad, 1)).toBe("")
      }
      const flip = (sig: string) => (sig[0] === "A" ? "B" : "A") + sig.slice(1)
      reject(3, flip(valid[3]!))
      reject(6, flip(valid[6]!))
      reject(2, "deployment-key")
      reject(5, "release-key")
      reject(2, "unknown-key")
      reject(3, valid[3]! + "=")
      reject(1, Buffer.from(Buffer.from(valid[1]!, "base64").toString().replace("build-1", "build-2")).toString("base64"))
      reject(4, Buffer.from(Buffer.from(valid[4]!, "base64").toString().replace('"sequence":1', '"sequence":2')).toString("base64"))
      const wrongKey = [...valid]
      wrongKey[3] = rawSign(null, Buffer.from(valid[1]!, "base64"), deploymentKey.privateKey).toString("base64url")
      expect(run(root, "stage-raw", wrongKey, 1)).toBe("")
      const wrongId = [...valid]
      const bytes = Buffer.from(Buffer.from(valid[1]!, "base64").toString().replace('"keyId":"release-key"', '"keyId":"other-key"'))
      wrongId[1] = bytes.toString("base64")
      wrongId[3] = rawSign(null, bytes, releaseKey.privateKey).toString("base64url")
      expect(run(root, "stage-raw", wrongId, 1)).toBe("")
      const invalidSPKI = Buffer.from(keyEnv.OTA_TEST_RELEASE_KEY, "base64")
      invalidSPKI[8] ^= 1
      expect(run(root, "stage-raw", valid, 1, fingerprint, { ...keyEnv, OTA_TEST_RELEASE_KEY: invalidSPKI.toString("base64") })).toBe("")
      expect(run(root, "stage-raw", valid)).toBe("staged")
    }, 30000)

    test("without a platform Ed25519 provider, staging uses only the host engine and fails closed without one", () => {
      if (platform !== "java") return
      const root = freshRoot()
      const id = artifact(root, "rel_fallback1", "fallback bundle")
      // Same signed pair, three engines: a real one accepts, a rejecting one refuses, none at all refuses.
      expect(run(root, "stage", id.args, 0, fingerprint, { ...keyEnv, OTA_TEST_ENGINE: "fallback-jca" })).toBe("staged")
      const other = freshRoot()
      const otherId = artifact(other, "rel_fallback2", "fallback bundle 2")
      expect(() => run(other, "stage", otherId.args, 0, fingerprint, { ...keyEnv, OTA_TEST_ENGINE: "fallback-reject" })).toThrow()
      expect(() => run(other, "stage", otherId.args, 0, fingerprint, { ...keyEnv, OTA_TEST_ENGINE: "fallback-none" })).toThrow()
      // A provider listed first that cannot import public keys (AndroidKeyStore on Android 13+) is skipped, not trusted.
      const third = freshRoot()
      const thirdId = artifact(third, "rel_keystore1", "keystore-first bundle")
      expect(run(third, "stage", thirdId.args, 0, fingerprint, { ...keyEnv, OTA_TEST_ENGINE: "keystore-first" })).toBe("staged")
    })

    test("correctly signed incompatible identity, artifact, policy and timestamps fail closed", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_identity-1", "signed")
      const mutations: Array<(p: ReturnType<typeof signedPair>) => void> = [
        p => { p.release.runtime.fingerprint = newFingerprint },
        p => { p.release.runtime.frameworkId = newFingerprint },
        p => { p.release.runtime.bundleFormat = "other" },
        p => { p.release.application.publicId = "app_pub_ffffffffffffffff" },
        p => { p.release.application.platform = platform === "swift" ? "android" : "ios" },
        p => { p.deployment.applicationPublicId = "app_pub_ffffffffffffffff" },
        p => { p.deployment.runtimeFingerprint = newFingerprint },
        p => { p.deployment.platform = platform === "swift" ? "android" : "ios" },
        p => { p.deployment.channel = "beta" },
        p => { p.deployment.environment = "preview" },
        p => { p.deployment.releaseId = "rel_different-1" },
        p => { p.deployment.rollout.percentage = 50 },
        p => { p.deployment.rollout.paused = true },
        p => { p.deployment.policy.changeClass = "native" },
        p => { p.deployment.policy.distributionProfile = "app-store-public" },
        p => { p.deployment.expiresAt = new Date(Date.now() - 1000).toISOString() },
        p => { p.deployment.issuedAt = new Date(Date.now() + 60000).toISOString() },
        p => { p.release.createdAt = "2026-02-30T01:00:00.000Z" },
        p => { p.release.artifacts[0]!.size += 1 },
        p => { p.release.artifacts[0]!.path = "sha256/00/" + "0".repeat(64) },
        p => { p.release.artifacts[0]!.artifactId = "sha256:" + "0".repeat(64) },
        p => { p.release.artifacts.push({ ...p.release.artifacts[0]! }) },
        p => { p.deployment.sequence = Number.MAX_SAFE_INTEGER + 1 },
        p => { p.deployment.sequence = 0 },
      ]
      for (const mutate of mutations) {
        const pair = signedPair(one.args, 1)
        mutate(pair)
        expect(run(root, "stage-raw", encodePair(pair), 1)).toBe("")
      }
      expect(run(root, "stage-raw", encodePair(signedPair(one.args, 1)))).toBe("staged")
    }, 60000)

    test("a valid signature cannot bypass the strict grammar (duplicate, unknown, escaped and reordered fields)", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_grammar-1", "signed")
      const valid = encodePair(signedPair(one.args, 1))
      const json = Buffer.from(valid[1]!, "base64").toString()
      for (const malformed of [
        json.replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1'),
        json.replace('"schemaVersion":1', '"schemaVersion":1,"unexpected":true'),
        json.replace('"schemaVersion":1', '"schemaVersion":1.0'),
        json.replace('"build-1"', '"build\\u002d1"'),
        json.replace('"build-1"', '"café"'),
        JSON.stringify(signedPair(one.args, 1).release),
      ]) {
        const bytes = Buffer.from(malformed)
        const invalid = [...valid]
        invalid[1] = bytes.toString("base64")
        invalid[3] = rawSign(null, bytes, releaseKey.privateKey).toString("base64url")
        expect(run(root, "stage-raw", invalid, 1)).toBe("")
      }
      expect(run(root, "stage-raw", valid)).toBe("staged")
    }, 30000)

    test("sequence is atomic, monotone across rollback and process restart, and survives runtime upgrade", () => {
      const root = freshRoot()
      const one = artifact(root, "rel_sequence-1", "one")
      const two = artifact(root, "rel_sequence-2", "two")
      const three = artifact(root, "rel_sequence-3", "three")
      expect(run(root, "stage-raw", encodePair(signedPair(one.args, 10)))).toBe("staged")
      expect(run(root, "rollback")).toBe("rolled-back")
      expect(run(root, "stage-raw", encodePair(signedPair(two.args, 10)), 1)).toBe("")
      expect(run(root, "stage-raw", encodePair(signedPair(two.args, 9)), 1)).toBe("")
      expect(run(root, "stage-raw", encodePair(signedPair(two.args, 11)))).toBe("staged")
      // A valid higher sequence rejected due to pending conflict is not consumed.
      expect(run(root, "stage-raw", encodePair(signedPair(three.args, 20)), 1)).toBe("")
      expect(run(root, "rollback")).toBe("rolled-back")
      expect(run(root, "stage-raw", encodePair(signedPair(three.args, 12)))).toBe("staged")
      expect(run(root, "boot", [], 1, fingerprint, { ...keyEnv, OTA_TEST_CHANNEL: "beta" })).toBe("")
      expect(run(root, "boot", [], 0, newFingerprint)).toBe("embedded")
      expect(run(root, "stage-raw", encodePair(signedPair(one.args, 12, newFingerprint)), 1, newFingerprint)).toBe("")
      expect(run(root, "stage-raw", encodePair(signedPair(one.args, 13, newFingerprint)), 0, newFingerprint)).toBe("staged")
    }, 30000)

    // Keep the release payload unchanged across deployments: the server
    // authorizes the exact previously healthy artifact with a new sequence.
    function healthyPair() {
      const root = freshRoot()
      const a = artifact(root, "rel_rollback-a", "original-A")
      const b = artifact(root, "rel_rollback-b", "original-B")
      const originalA = signedPair(a.args, 1)
      const originalB = signedPair(b.args, 2)
      for (const pair of [originalA, originalB]) {
        expect(run(root, "stage-raw", encodePair(pair))).toBe("staged")
        expect(run(root, "activate", [pair.release.releaseId])).toBe("scheduled")
        expect(run(root, "confirm")).toBe(pair.release.releaseId + " pending")
      }
      expect(run(root, "boot")).toBe(b.id + " active")
      function rollback(sequence: number) {
        return { release: originalA.release, deployment: { ...originalA.deployment, sequence, deploymentId: "dep_rollback-a" } }
      }
      return { root, a, b, originalA, originalB, rollback }
    }

    test("server-signed rollback A→B→A is one-shot, exact, and cannot replay", () => {
      const { root, a, b, originalA, originalB, rollback } = healthyPair()
      expect(run(root, "stage-raw", encodePair(originalA), 1)).toBe("")
      expect(run(root, "stage-raw", encodePair(rollback(2)), 1)).toBe("")

      // The new signature is valid and the alternate file exists with its
      // own correct digest/size; it must not replace the known release ID.
      const replacement = artifact(root, a.id, "modified-A")
      expect(run(root, "stage-raw", encodePair(signedPair(replacement.args, 3)), 1)).toBe("")
      const wrongSize = structuredClone(rollback(3))
      wrongSize.release.artifacts[0]!.size += 1
      expect(run(root, "stage-raw", encodePair(wrongSize), 1)).toBe("")
      const wrongIdentity = structuredClone(rollback(3))
      wrongIdentity.release.runtime.frameworkId = newFingerprint
      expect(run(root, "stage-raw", encodePair(wrongIdentity), 1)).toBe("")
      const tampered = encodePair(rollback(3))
      tampered[6] = (tampered[6]![0] === "A" ? "B" : "A") + tampered[6]!.slice(1)
      expect(run(root, "stage-raw", tampered, 1)).toBe("")
      const partial = structuredClone(rollback(3))
      partial.deployment.rollout.percentage = 50
      expect(run(root, "stage-raw", encodePair(partial), 1)).toBe("")

      // None of those failures consumed sequence 3.
      const valid = encodePair(rollback(3))
      expect(run(root, "stage-raw", valid)).toBe("staged")
      expect(run(root, "boot")).toBe(b.id + " active")
      expect(run(root, "activate", [a.id])).toBe("scheduled")
      expect(run(root, "resolver-confirm")).toBe(a.id + " pending")
      expect(run(root, "boot")).toBe(a.id + " active")
      expect(run(root, "stage-raw", valid, 1)).toBe("")
      expect(run(root, "stage-raw", encodePair(originalB), 1)).toBe("")
      // B was retained as the newly previous healthy release.
      const redeployB = { release: originalB.release, deployment: { ...originalB.deployment, sequence: 4 } }
      expect(run(root, "stage-raw", encodePair(redeployB))).toBe("staged")
      expect(run(root, "activate", [b.id])).toBe("scheduled")
      expect(run(root, "confirm")).toBe(b.id + " pending")
      expect(run(root, "boot")).toBe(b.id + " active")
    }, 60000)

    test("killed signed rollback attempt restores B and removes failed A from previous", async () => {
      const { root, a, b, rollback } = healthyPair()
      expect(run(root, "stage-raw", encodePair(rollback(3)))).toBe("staged")
      expect(run(root, "activate", [a.id])).toBe("scheduled")
      const holder = Bun.spawn([...command, root, fingerprint, "hold"], {
        stdin: "pipe", stdout: "pipe", stderr: "pipe", env: keyEnv,
      })
      try {
        const reader = holder.stdout.getReader()
        let output = ""
        const deadline = setTimeout(() => holder.kill("SIGKILL"), 10000)
        try {
          while (!output.includes("READY\n")) {
            const result = await reader.read()
            if (result.done) throw new Error("rollback holder exited before acquiring lease")
            output += new TextDecoder().decode(result.value)
          }
        } finally { clearTimeout(deadline); reader.releaseLock() }
        expect(run(root, "boot", [], 1)).toBe("")
        holder.kill("SIGKILL")
        await holder.exited
        expect(run(root, "boot")).toBe(b.id + " active")
        expect(run(root, "stage-raw", encodePair(rollback(4)), 1)).toBe("")
        // A is rejected, so a later local rollback cannot resurrect it.
        expect(run(root, "rollback")).toBe("rolled-back")
        expect(run(root, "boot")).toBe("embedded")
      } finally {
        if (holder.exitCode === null) holder.kill("SIGKILL")
        await holder.exited
      }
    }, 60000)

    test("signed rollback failure paths remove the pending/previous alias without losing B", () => {
      for (const failure of ["reject", "tamper", "cancel"]) {
        const { root, a, b, rollback } = healthyPair()
        expect(run(root, "stage-raw", encodePair(rollback(3)))).toBe("staged")
        if (failure === "cancel") {
          expect(run(root, "rollback")).toBe("rolled-back")
        } else {
          expect(run(root, "activate", [a.id])).toBe("scheduled")
          if (failure === "tamper") writeFileSync(a.path, "corrupted!")
          else expect(run(root, "resolver-reject")).toBe(a.id + " pending")
        }
        expect(run(root, "boot")).toBe(b.id + " active")
        // Restore the exact file to demonstrate denial is due to rejection.
        writeFileSync(a.path, "original-A")
        expect(run(root, "stage-raw", encodePair(rollback(4)), 1)).toBe("")
        expect(run(root, "rollback")).toBe("rolled-back")
        expect(run(root, "boot")).toBe("embedded")
      }
    }, 60000)

    test("local active failure while signed rollback is staged consumes the exact pending alias", () => {
      const { root, a, b, rollback, originalB } = healthyPair()
      expect(run(root, "stage-raw", encodePair(rollback(3)))).toBe("staged")
      writeFileSync(b.path, "corrupted!")
      expect(run(root, "boot")).toBe(a.id + " active")
      expect(run(root, "boot")).toBe(a.id + " active")
      expect(run(root, "activate", [a.id], 1)).toBe("")
      writeFileSync(b.path, "original-B")
      expect(run(root, "stage-raw", encodePair({
        release: originalB.release, deployment: { ...originalB.deployment, sequence: 4 }
      }), 1)).toBe("")
      const c = artifact(root, "rel_rollback-c", "original-C")
      expect(run(root, "stage-raw", encodePair(signedPair(c.args, 3)), 1)).toBe("")
      expect(run(root, "stage-raw", encodePair(signedPair(c.args, 4)))).toBe("staged")
    }, 60000)

  })
}

function compile(binary: string, args: string[]) {
  const result = spawnSync(binary, args, { encoding: "utf8", timeout: 80000 })
  if (result.status !== 0) throw new Error(`${binary} failed: ${result.stdout}\n${result.stderr}`)
}
