import { readFileSync } from "node:fs"
import { join } from "node:path"
import { expect, test } from "bun:test"
import { packageRoot, preparePatchedRuntime, runtimeRoot } from "./helpers"

const integrationTest = runtimeRoot ? test : test.skip

integrationTest("applies cleanly to the exact installed NitroUI 0.3.0 runtime sources", () => {
  const fixture = preparePatchedRuntime()
  try {
    const delegate = readFileSync(join(fixture.root, "Sources/NitroUIRuntime/NitroUIAppDelegate.swift"), "utf8")
    const sceneDelegate = readFileSync(join(fixture.root, "Sources/NitroUIRuntime/NitroUISceneDelegate.swift"), "utf8")
    const activity = readFileSync(join(fixture.root, "android/src/main/java/com/margelo/nitroui/runtime/NitroActivity.kt"), "utf8")
    const patch = readFileSync(join(packageRoot, "patches/nitro-ui-runtime@0.3.0.patch"), "utf8")

    expect(delegate).toContain("public static var bundleResolver: (any NitroBundleResolver)?")
    expect(delegate).toContain("NitroBundlePathResolver.resolveAllowedOTAFile")
    expect(sceneDelegate).toContain("didMountFirstRoot()")
    expect(activity).toContain("protected open fun resolveBundleFile(): File")
    expect(activity).toContain("protected open fun onBundleReady(bundleFile: File)")
    expect(activity).toContain("NitroBundlePathResolver.resolveAllowedBundle")
    expect(patch).not.toContain("JSRuntime.swift")
    expect(patch).not.toContain("JSRuntime.kt")
  } finally {
    fixture.cleanup()
  }
})
