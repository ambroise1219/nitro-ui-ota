import Foundation
import Darwin

@main
struct SwiftBootStoreHarness {
  @MainActor static func main() {
    do {
      let args = Array(CommandLine.arguments.dropFirst())
      let root = URL(fileURLWithPath: args[0], isDirectory: true)
      let env = ProcessInfo.processInfo.environment
      let verifier = try NitroOTAVerifier(applicationPublicId: "app_pub_0123456789abcdef", platform: "ios",
        environment: "production", channel: env["OTA_TEST_CHANNEL"] ?? "stable", runtimeFingerprint: args[1],
        bundleFormat: "hermes-hbc-v1", frameworkId: "sha256:" + String(repeating: "c", count: 64),
        releaseKeys: ["release-key": Data(base64Encoded: env["OTA_TEST_RELEASE_KEY"]!)!],
        deploymentKeys: ["deployment-key": Data(base64Encoded: env["OTA_TEST_DEPLOYMENT_KEY"]!)!])
      let store = try NitroOTABootStore(root: root, verifier: verifier)
      let command = args[2]
      func stage() throws {
        guard let releaseBytes = Data(base64Encoded: args[4]), let deploymentBytes = Data(base64Encoded: args[7]) else {
          throw NitroOTABootError.invalidMetadata
        }
        try store.stageSignedRelease(release: NitroOTASignedPayload(bytes: releaseBytes, keyId: args[5], signature: args[6]),
          deployment: NitroOTASignedPayload(bytes: deploymentBytes, keyId: args[8], signature: args[9]))
      }
      func printBoot(_ boot: NitroOTABootSelection?) {
        if let boot { print("\(boot.release.releaseId) \(boot.attemptId == nil ? "active" : "pending")") }
        else { print("embedded") }
      }
      switch command {
      case "stage", "stage-raw":
        try stage()
        print("staged")
      case "activate":
        try store.activateOnNextLaunch(releaseId: args[3])
        print("scheduled")
      case "rollback":
        try store.rollbackToPrevious()
        print("rolled-back")
      case "external-rollback":
        guard try store.beginBoot() != nil else { throw NitroOTABootError.invalidTransition }
        let other = try NitroOTABootStore(root: root, verifier: verifier)
        try other.rollbackToPrevious()
        guard try store.beginBoot() == nil else { throw NitroOTABootError.invalidTransition }
        print("embedded")
      case "stage-after-boot":
        let before = try store.beginBoot()
        try stage()
        try store.activateOnNextLaunch(releaseId: args[3])
        guard try store.beginBoot() == before else { throw NitroOTABootError.invalidTransition }
        printBoot(before)
      case "boot", "confirm", "reject", "wrong-confirm", "hold", "resolver-confirm", "resolver-reject":
        let boot = try store.beginBoot()
        guard try store.beginBoot() == boot else { throw NitroOTABootError.invalidTransition }
        if command == "confirm", let boot {
          try store.markReady(boot, actualBundleURL: boot.bundleURL)
        } else if command == "reject", let boot {
          try store.rejectBoot(boot)
        } else if command == "wrong-confirm", let boot {
          try store.markReady(boot, actualBundleURL: root.appendingPathComponent("wrong.hbc"))
        } else if command == "resolver-confirm", let boot {
          let resolver = NitroOTABootResolver(store: store)
          guard try resolver.resolveBundleURL(in: store.root) == boot.bundleURL else {
            throw NitroOTABootError.invalidTransition
          }
          resolver.didMountFirstRoot(bundleURL: boot.bundleURL)
        } else if command == "resolver-reject", let boot {
          let resolver = NitroOTABootResolver(store: store)
          _ = try resolver.resolveBundleURL(in: store.root)
          resolver.didRejectBundle(bundleURL: boot.bundleURL)
        }
        printBoot(boot)
        if command == "hold" {
          // Ready marker is flushed by FileHandle, even with stdout piped.
          try FileHandle.standardOutput.write(contentsOf: Data("READY\n".utf8))
          _ = readLine()
        }
      default:
        throw NitroOTABootError.invalidTransition
      }
    } catch {
      FileHandle.standardError.write(Data("boot store error: \(error)\n".utf8))
      exit(1)
    }
  }
}
