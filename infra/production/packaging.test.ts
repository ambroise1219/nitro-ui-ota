import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "../..");
const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");

describe("production packaging", () => {
  test("the image creates the artifact root owner-only, as the filesystem store requires", () => {
    // A fresh named volume copies this directory's owner and mode; anything wider than 0700 makes every upload fail (503).
    expect(dockerfile).toMatch(/install -d -m 0700 -o node -g node \/var\/lib\/ota\/artifacts/);
    expect(dockerfile).not.toMatch(/mkdir -p \/var\/lib\/ota\/artifacts/);
  });

  // Real image, real named volume, real store: run with OTA_DOCKER_E2E=1 (needs a Docker daemon, builds the image).
  test.skipIf(process.env.OTA_DOCKER_E2E !== "1")("a fresh artifacts volume accepts a stored artifact", () => {
    const tag = `ota-packaging-e2e:${Date.now()}`;
    const volume = `ota-packaging-e2e-${Date.now()}`;
    const docker = (...args: string[]) => {
      const run = Bun.spawnSync(["docker", ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
      if (run.exitCode !== 0) throw new Error(`docker ${args[0]}: ${run.stderr.toString().slice(-1500)}`);
      return run.stdout.toString();
    };
    const script = `
      const { FileSystemArtifactStore } = require("/app/packages/storage/dist/index.js");
      const { createHash } = require("node:crypto");
      const { statSync } = require("node:fs");
      (async () => {
        const body = Buffer.from("ota packaging e2e");
        const sha256 = createHash("sha256").update(body).digest("hex");
        const store = new FileSystemArtifactStore({ rootDirectory: "/var/lib/ota/artifacts" });
        await store.put({ body, sha256, size: body.length, contentType: "application/octet-stream" });
        const chunks = [];
        for await (const chunk of await store.get(sha256)) chunks.push(chunk);
        const mode = (statSync("/var/lib/ota/artifacts").mode & 0o777).toString(8);
        console.log(JSON.stringify({ mode, roundTrip: Buffer.concat(chunks).equals(body) }));
      })().catch((error) => { console.error(String(error)); process.exit(1); });`;
    docker("build", "-q", "-t", tag, ".");
    try {
      const out = docker("run", "--rm", "-v", `${volume}:/var/lib/ota/artifacts`, tag, "node", "-e", script);
      expect(JSON.parse(out.trim().split("\n").pop()!)).toEqual({ mode: "700", roundTrip: true });
    } finally {
      Bun.spawnSync(["docker", "volume", "rm", "-f", volume]);
      Bun.spawnSync(["docker", "image", "rm", "-f", tag]);
    }
  }, 900_000);
});
