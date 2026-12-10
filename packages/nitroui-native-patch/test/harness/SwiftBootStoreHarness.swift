import Foundation
import Darwin

@main
struct SwiftBootStoreHarness {
  @MainActor static func main() {
    do {
      let args = Array(CommandLine.arguments.dropFirst())
      let root = URL(fileURLWithPath: args[0], isDirectory: true)
      let store = try NitroOTABootStore(root: root, runtimeFingerprint: args[1])
      let command = args[2]
      func release() -> NitroOTARelease {
        NitroOTARelease(releaseId: args[3], runtimeFingerprint: args[1],
                        sha256: args[4], size: Int64(args[5])!)
      }
      func printBoot(_ boot: NitroOTABootSelection?) {
        if let boot { print("\(boot.release.releaseId) \(boot.attemptId == nil ? "active" : "pending")") }
        else { print("embedded") }
      }
      switch command {
      case "stage":
        try store.stageVerifiedRelease(release())
        print("staged")
      case "activate":
        try store.activateOnNextLaunch(releaseId: args[3])
        print("scheduled")
      case "rollback":
        try store.rollbackToPrevious()
        print("rolled-back")
      case "external-rollback":
        guard try store.beginBoot() != nil else { throw NitroOTABootError.invalidTransition }
        let other = try NitroOTABootStore(root: root, runtimeFingerprint: args[1])
        try other.rollbackToPrevious()
        guard try store.beginBoot() == nil else { throw NitroOTABootError.invalidTransition }
        print("embedded")
      case "stage-after-boot":
        let before = try store.beginBoot()
        try store.stageVerifiedRelease(release())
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
