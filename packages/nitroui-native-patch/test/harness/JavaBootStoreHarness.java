package com.margelo.nitroui.runtime;

import java.io.File;
import java.io.IOException;
import java.util.Base64;
import java.util.Collections;

public final class JavaBootStoreHarness {
  private static void printBoot(NitroOTABootStore.Selection boot) {
    if (boot == null) System.out.println("embedded");
    else System.out.println(boot.release.releaseId + " " + (boot.attemptId == null ? "active" : "pending"));
  }

  private static void stage(NitroOTABootStore store, String[] args) throws IOException {
    store.stageSignedRelease(new NitroOTAVerifier.SignedPayload(Base64.getDecoder().decode(args[4]), args[5], args[6]),
      new NitroOTAVerifier.SignedPayload(Base64.getDecoder().decode(args[7]), args[8], args[9]));
  }

  private static final java.util.concurrent.atomic.AtomicInteger fallbackCalls = new java.util.concurrent.atomic.AtomicInteger();

  /** OTA_TEST_ENGINE simulates a platform without Ed25519 (Android before API 33) and its host-supplied engine. */
  private static void configureEngine() {
    String engine = System.getenv("OTA_TEST_ENGINE");
    if (engine == null) return;
    if (engine.equals("keystore-first")) {
      // Android 13+ lists AndroidKeyStore first for KeyFactory.Ed25519, and it cannot import X.509 public keys.
      java.security.Security.insertProviderAt(new KeyStoreLikeProvider(), 1);
      return;
    }
    NitroOTAVerifier.ignorePlatformProvider = true;
    switch (engine) {
      case "fallback-none": NitroOTAVerifier.fallbackEngine = null; break;
      case "fallback-reject": NitroOTAVerifier.fallbackEngine = (der, message, signature) -> { fallbackCalls.incrementAndGet(); return false; }; break;
      case "fallback-jca": NitroOTAVerifier.fallbackEngine = (der, message, signature) -> {
        fallbackCalls.incrementAndGet();
        java.security.Signature verifier = java.security.Signature.getInstance("Ed25519");
        verifier.initVerify(java.security.KeyFactory.getInstance("Ed25519").generatePublic(new java.security.spec.X509EncodedKeySpec(der)));
        verifier.update(message);
        return verifier.verify(signature);
      }; break;
      default: throw new IllegalArgumentException(engine);
    }
  }

  public static final class KeyStoreLikeKeyFactory extends java.security.KeyFactorySpi {
    public KeyStoreLikeKeyFactory() {}
    // Returns a key no Signature can use: the JVM would fail over past a throwing KeyFactory, Android does not.
    @Override protected java.security.PublicKey engineGeneratePublic(java.security.spec.KeySpec spec) {
      return new java.security.PublicKey() {
        public String getAlgorithm() { return "Ed25519"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
      };
    }
    @Override protected java.security.PrivateKey engineGeneratePrivate(java.security.spec.KeySpec spec) throws java.security.spec.InvalidKeySpecException { throw new java.security.spec.InvalidKeySpecException("unsupported"); }
    @Override protected <T extends java.security.spec.KeySpec> T engineGetKeySpec(java.security.Key key, Class<T> spec) throws java.security.spec.InvalidKeySpecException { throw new java.security.spec.InvalidKeySpecException("unsupported"); }
    @Override protected java.security.Key engineTranslateKey(java.security.Key key) throws java.security.InvalidKeyException { throw new java.security.InvalidKeyException("unsupported"); }
  }
  static final class KeyStoreLikeProvider extends java.security.Provider {
    KeyStoreLikeProvider() {
      super("KeyStoreLike", "1.0", "Imitates AndroidKeyStore: lists KeyFactory.Ed25519 but yields keys nothing can verify with");
      putService(new java.security.Provider.Service(this, "KeyFactory", "Ed25519", KeyStoreLikeKeyFactory.class.getName(), null, null));
    }
  }

  public static void main(String[] args) throws Exception {
    configureEngine();
    try { run(args); } finally {
      // The fallback must really have verified the signatures, not been bypassed.
      String engine = System.getenv("OTA_TEST_ENGINE");
      if (engine != null && !engine.equals("keystore-first") && args[2].startsWith("stage") && fallbackCalls.get() == 0) System.exit(9);
    }
  }

  private static void run(String[] args) throws Exception {
    File root = new File(args[0]);
    String channel = System.getenv("OTA_TEST_CHANNEL");
    NitroOTAVerifier verifier = new NitroOTAVerifier("app_pub_0123456789abcdef", "android",
      "production", channel == null ? "stable" : channel, args[1], "hermes-hbc-v1",
      "sha256:" + String.join("", Collections.nCopies(64, "c")),
      Collections.singletonMap("release-key", Base64.getDecoder().decode(System.getenv("OTA_TEST_RELEASE_KEY"))),
      Collections.singletonMap("deployment-key", Base64.getDecoder().decode(System.getenv("OTA_TEST_DEPLOYMENT_KEY"))));
    NitroOTABootStore store = new NitroOTABootStore(root, verifier);
    String command = args[2];
    switch (command) {
      case "stage": case "stage-raw":
        stage(store, args);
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
        new NitroOTABootStore(root, verifier).rollbackToPrevious();
        if (store.beginBoot() != null) throw new IOException("revoked boot remained selected");
        System.out.println("embedded");
        return;
      case "stage-after-boot":
        NitroOTABootStore.Selection before = store.beginBoot();
        stage(store, args);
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
