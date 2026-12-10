package com.margelo.nitroui.runtime;

import java.io.File;

public final class AndroidPathGuardHarness {
  public static void main(String[] args) {
    if (args.length != 4) throw new IllegalArgumentException("Expected candidate, OTA directory, app-private directory, and embedded bundle.");
    File allowed = NitroBundlePathResolver.resolveAllowedBundle(
      new File(args[0]),
      new File(args[1]),
      new File(args[2]),
      new File(args[3])
    );
    System.out.print(allowed != null);
  }
}
