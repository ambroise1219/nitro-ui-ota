package com.margelo.nitroui.runtime;

import java.io.File;
import java.io.IOException;

public final class JavaBootStoreHarness {
  private static void printBoot(NitroOTABootStore.Selection boot) {
    if (boot == null) System.out.println("embedded");
    else System.out.println(boot.release.releaseId + " " + (boot.attemptId == null ? "active" : "pending"));
  }

  private static NitroOTABootStore.Release release(String[] args) {
    return new NitroOTABootStore.Release(args[3], args[1], args[4], Long.parseLong(args[5]));
  }

  public static void main(String[] args) throws Exception {
    File root = new File(args[0]);
    NitroOTABootStore store = new NitroOTABootStore(root, args[1]);
    String command = args[2];
    switch (command) {
      case "stage":
        store.stageVerifiedRelease(release(args));
        System.out.println("staged");
        return;
      case "activate":
        store.activateOnNextLaunch(args[3]);
        System.out.println("scheduled");
        return;
      case "rollback":
        store.rollbackToPrevious();
        System.out.println("rolled-back");
        return;
      case "external-rollback":
        if (store.beginBoot() == null) throw new IOException("no OTA boot to roll back");
        new NitroOTABootStore(root, args[1]).rollbackToPrevious();
        if (store.beginBoot() != null) throw new IOException("revoked boot remained selected");
        System.out.println("embedded");
        return;
      case "stage-after-boot":
        NitroOTABootStore.Selection before = store.beginBoot();
        store.stageVerifiedRelease(release(args));
        store.activateOnNextLaunch(args[3]);
        if (store.beginBoot() != before) throw new IOException("reload consumed an activation");
        printBoot(before);
        return;
      case "boot": case "confirm": case "reject": case "wrong-confirm": case "hold":
      case "resolver-confirm": case "resolver-reject":
        NitroOTABootStore.Selection boot = store.beginBoot();
        if (store.beginBoot() != boot) throw new IOException("selection changed in process");
        if (command.equals("confirm") && boot != null) store.markReady(boot, boot.bundleFile);
        else if (command.equals("reject") && boot != null) store.rejectBoot(boot);
        else if (command.equals("wrong-confirm") && boot != null) store.markReady(boot, new File(root, "wrong.hbc"));
        else if (command.equals("resolver-confirm") && boot != null) {
          NitroOTABootResolver resolver = new NitroOTABootResolver(root.getParentFile(), store);
          if (!boot.bundleFile.equals(resolver.resolveBundleFile())) throw new IOException("wrong resolver bundle");
          resolver.onBundleReady(boot.bundleFile);
        } else if (command.equals("resolver-reject") && boot != null) {
          NitroOTABootResolver resolver = new NitroOTABootResolver(root.getParentFile(), store);
          resolver.resolveBundleFile();
          resolver.onBundleRejected(boot.bundleFile);
        }
        printBoot(boot);
        if (command.equals("hold")) {
          System.out.println("READY");
          System.out.flush();
          System.in.read();
        }
        return;
      default:
        throw new IOException("unknown command");
    }
  }
}
