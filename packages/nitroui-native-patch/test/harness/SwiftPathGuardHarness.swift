import Foundation

@main
struct SwiftPathGuardHarness {
  static func main() {
    let arguments = Array(CommandLine.arguments.dropFirst())
    guard arguments.count == 3 else { fatalError("Expected candidate, OTA directory, and app-private directory.") }
    let candidate = URL(fileURLWithPath: arguments[0])
    let otaDirectory = URL(fileURLWithPath: arguments[1], isDirectory: true)
    let appPrivateDirectory = URL(fileURLWithPath: arguments[2], isDirectory: true)
    print(NitroBundlePathResolver.resolveAllowedOTAFile(candidate, in: otaDirectory, appPrivateDirectory: appPrivateDirectory) != nil)
  }
}
