import { afterEach, describe, expect, it } from "bun:test";
import { createServer, type AddressInfo } from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { access, mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { runCli, type CliRuntime } from "../src/cli.js";
import { parseJsonUniqueKeys } from "../src/json.js";
import { canonicalize, fingerprintRuntime } from "../src/runtime-descriptor.js";

const temporaryDirectories: string[] = [];

async function temporaryDirectory(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "ota-cli-test-"));
  temporaryDirectories.push(directory);
  return directory;
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

function runtime(overrides: Partial<CliRuntime> = {}): CliRuntime & { stdoutLines: string[]; stderrLines: string[] } {
  const stdoutLines: string[] = [];
  const stderrLines: string[] = [];
  return {
    cwd: "/tmp", env: {}, nodeVersion: "v22.20.0", fetch: globalThis.fetch,
    stdout: (value) => stdoutLines.push(value), stderr: (value) => stderrLines.push(value),
    ...overrides, stdoutLines, stderrLines,
  };
}

function jsonOutput(io: ReturnType<typeof runtime>): Record<string, unknown> {
  return JSON.parse(io.stdoutLines.join("")) as Record<string, unknown>;
}

function sampleRuntimeDescriptor(): Record<string, unknown> {
  const runtimeData = {
    applicationId: "com.example.app", platform: "ios", architecture: "arm64", minimumOsVersion: "17.0", buildConfiguration: "release",
    versions: { nitroUi: "0.3.0", nitroCore: "0.3.0", react: "19.0.0", renderer: "0.3.0", navigation: "0.3.0", nativeModules: { ExampleModule: "1.0.0" } },
    frameworkId: `sha256:${"a".repeat(64)}`,
    hermes: { version: "260318099.0.0", compilerHash: `sha256:${"b".repeat(64)}`, bytecodeVersion: "100", flags: ["-O"] },
    bundler: { configHash: `sha256:${"c".repeat(64)}`, plugins: ["nitro-ui-bundler"], lockfileHash: `sha256:${"d".repeat(64)}`, patchesHash: `sha256:${"e".repeat(64)}` },
    assets: { resolverVersion: 1 }, manifestFormatVersion: 1,
  };
  return { schemaVersion: 1, native: { version: "1.0.0", build: "12" }, runtime: runtimeData, runtimeFingerprint: fingerprintRuntime(runtimeData) };
}

describe("ota CLI", () => {
  it("prints help and version", async () => {
    const help = runtime();
    expect(await runCli(["--help"], help)).toBe(0);
    expect(help.stdoutLines.join("")).toContain("apps list");
    const version = runtime();
    expect(await runCli(["--version"], version)).toBe(0);
    expect(version.stdoutLines.join("")).toBe("0.1.0\n");
    const jsonVersion = runtime();
    expect(await runCli(["--version", "--json"], jsonVersion)).toBe(0);
    expect(JSON.stringify(jsonOutput(jsonVersion))).toContain('"version":"0.1.0"');
  });

  it("reports missing token without attempting a request", async () => {
    const io = runtime({ env: { OTA_API_URL: "https://ota.example.test" } });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(5);
    expect(jsonOutput(io).ok).toBe(false);
    expect(JSON.stringify(jsonOutput(io))).not.toContain("Bearer");
  });

  it("reports missing API URL without exposing a configured token", async () => {
    const io = runtime({ env: { OTA_TOKEN: "never-print-this" } });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(4);
    expect(io.stdoutLines.join("")).not.toContain("never-print-this");
  });

  it("clearly reports commands whose server workflows are not implemented", async () => {
    const io = runtime();
    expect(await runCli(["release", "publish"], io)).toBe(2);
    expect(io.stderrLines.join("")).toContain("UNSUPPORTED_COMMAND");
    expect(io.stderrLines.join("")).toContain("Admin API workflow is not ready");
  });

  it("lists applications and emits a stable JSON envelope", async () => {
    let requestUrl = "";
    let authorization = "";
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "secret-token" },
      fetch: (async (input, init) => {
        requestUrl = String(input);
        authorization = new Headers(init?.headers).get("authorization") ?? "";
        return new Response(JSON.stringify({ items: [{ id: "app_1", name: "Example", ["secret-token"]: "echo" }], nextCursor: "cursor_secret-token" }), { status: 200 });
      }) as typeof fetch,
    });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(0);
    expect(requestUrl).toBe("https://ota.example.test/api/v1/admin/applications?limit=100");
    expect(authorization).toBe("Bearer secret-token");
    expect(jsonOutput(io).ok).toBe(true);
    expect(JSON.stringify(jsonOutput(io))).not.toContain("secret-token");
  });

  it("redacts a token echoed by an API error", async () => {
    const token = "top-secret-token";
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: token },
      fetch: (async () => new Response(JSON.stringify({ message: `invalid token ${token}` }), { status: 401 })) as typeof fetch,
    });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(5);
    expect(io.stdoutLines.join("")).not.toContain(token);
  });

  it("returns a stable API error for server failures", async () => {
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "token" },
      fetch: (async () => new Response(JSON.stringify({ message: "temporarily unavailable" }), { status: 503 })) as typeof fetch,
    });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(6);
    expect(JSON.stringify(jsonOutput(io))).toContain("API_ERROR");
  });

  it("handles API network timeouts with a stable exit code", async () => {
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "token", OTA_TIMEOUT_MS: "100" },
      fetch: ((_input, init) => new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      })) as typeof fetch,
    });
    expect(await runCli(["apps", "list", "--json"], io)).toBe(7);
    expect(JSON.stringify(jsonOutput(io))).toContain("NETWORK_TIMEOUT");
  });

  it("rejects invalid config and secret fields", async () => {
    const cwd = await temporaryDirectory();
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, defaults: { app: "app_1" }, token: "do-not-store" }));
    const io = runtime({ cwd });
    expect(await runCli(["doctor", "--json"], io)).toBe(3);
    expect(io.stdoutLines.join("")).not.toContain("do-not-store");
    expect(jsonOutput(io).ok).toBe(false);
    expect(JSON.stringify(jsonOutput(io))).toContain('"status":"invalid"');
  });

  it("validates a runtime descriptor and reports its fingerprint", async () => {
    const cwd = await temporaryDirectory();
    const descriptor = sampleRuntimeDescriptor();
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify(descriptor));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(0);
    expect(JSON.stringify(jsonOutput(io))).toContain(String(descriptor.runtimeFingerprint));
  });

  it("rejects a runtime fingerprint mismatch", async () => {
    const cwd = await temporaryDirectory();
    const descriptor = sampleRuntimeDescriptor();
    descriptor.runtimeFingerprint = `sha256:${"f".repeat(64)}`;
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify(descriptor));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RUNTIME_DESCRIPTOR_INVALID");
  });

  it("detects changes to nested runtime fields", async () => {
    const cwd = await temporaryDirectory();
    const descriptor = sampleRuntimeDescriptor();
    const runtimeData = descriptor.runtime as Record<string, unknown>;
    runtimeData.versions = { ...(runtimeData.versions as Record<string, unknown>), nitroUi: "0.4.0" };
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify(descriptor));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RUNTIME_DESCRIPTOR_INVALID");
  });

  it("rejects lone UTF-16 surrogates and non-JSON values during JCS canonicalization", () => {
    expect(() => canonicalize({ architecture: String.fromCharCode(0xd800) })).toThrow("lone UTF-16 surrogate");
    expect(() => canonicalize({ architecture: "valid", nested: undefined })).toThrow("cannot be canonicalized");
    expect(() => parseJsonUniqueKeys('{"runtime":1,"runtime":2}')).toThrow("duplicate key");
  });

  it("validates local release artifacts and detects hash mismatches", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    await mkdir(releaseDirectory);
    const artifact = Buffer.from("example HBC bytes");
    await writeFile(join(releaseDirectory, "bundle.hbc"), artifact);
    const sha256 = createHash("sha256").update(artifact).digest("hex");
    const manifest = {
      schemaVersion: 1, releaseId: "rel_example", application: { publicId: "app_public_example", platform: "ios" },
      runtime: { fingerprint: `sha256:${"a".repeat(64)}`, bundleFormat: "hermes-hbc-v1", frameworkId: `sha256:${"b".repeat(64)}` },
      artifacts: [{ artifactId: `sha256:${sha256}`, kind: "bundle", sha256, size: artifact.length, contentType: "application/vnd.hermes.bytecode", file: "bundle.hbc" }],
    };
    const manifestPath = join(releaseDirectory, "manifest.json");
    await writeFile(manifestPath, JSON.stringify(manifest));
    const valid = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], valid)).toBe(0);
    expect(JSON.stringify(jsonOutput(valid))).toContain('"verified":true');

    manifest.artifacts[0]!.sha256 = "0".repeat(64);
    manifest.artifacts[0]!.artifactId = `sha256:${"0".repeat(64)}`;
    await writeFile(manifestPath, JSON.stringify(manifest));
    const invalid = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], invalid)).toBe(9);
    expect(JSON.stringify(jsonOutput(invalid))).toContain("RELEASE_INVALID");
  });

  it("rejects release artifacts that resolve outside the release directory", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    await mkdir(releaseDirectory);
    const outsidePath = join(cwd, "outside.hbc");
    const artifact = Buffer.from("outside artifact");
    await writeFile(outsidePath, artifact);
    await symlink(outsidePath, join(releaseDirectory, "linked.hbc"));
    const sha256 = createHash("sha256").update(artifact).digest("hex");
    const manifest = {
      schemaVersion: 1,
      releaseId: "rel_symlink",
      application: { publicId: "app_public_example", platform: "ios" },
      runtime: { fingerprint: `sha256:${"a".repeat(64)}`, bundleFormat: "hermes-hbc-v1", frameworkId: `sha256:${"b".repeat(64)}` },
      artifacts: [{ artifactId: `sha256:${sha256}`, kind: "bundle", sha256, size: artifact.length, contentType: "application/vnd.hermes.bytecode", file: "linked.hbc" }],
    };
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(manifest));
    const io = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RELEASE_INVALID");
  });

  it("doctor reports missing environment requirements without exposing values", async () => {
    const cwd = await temporaryDirectory();
    const io = runtime({ cwd, env: { OTA_TOKEN: "must-never-appear" } });
    expect(await runCli(["doctor", "--json"], io)).toBe(0);
    const output = JSON.stringify(jsonOutput(io));
    expect(output).toContain("environment.OTA_API_URL");
    expect(output).not.toContain("must-never-appear");
  });

  it("doctor returns a config error for an insecure Admin API URL", async () => {
    const cwd = await temporaryDirectory();
    const io = runtime({ cwd, env: { OTA_API_URL: "http://api.example.test", OTA_TOKEN: "secret" } });
    expect(await runCli(["doctor", "--json"], io)).toBe(3);
    expect(jsonOutput(io).ok).toBe(false);
    expect(io.stdoutLines.join("")).not.toContain("secret");
  });

  it("runs the CLI entrypoint against a local mock Admin API", async () => {
    const server = createServer((request, response) => {
      if (request.url !== "/api/v1/admin/applications?limit=100" || request.headers.authorization !== "Bearer integration-token") {
        response.writeHead(401, { "content-type": "application/json" });
        response.end(JSON.stringify({ message: "Unauthorized" }));
        return;
      }
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ data: [{ id: "app_local", name: "Local Mock App" }], nextCursor: "next-page" }));
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    try {
      const address = server.address() as AddressInfo;
      const cwd = await temporaryDirectory();
      const sourceEntrypoint = new URL("../src/bin.ts", import.meta.url).pathname;
      const builtEntrypoint = new URL("../dist/bin/ota.js", import.meta.url).pathname;
      let executable = process.execPath;
      let entrypoint = sourceEntrypoint;
      try {
        await access(builtEntrypoint);
        executable = "node";
        entrypoint = builtEntrypoint;
      } catch {
        // A clean source checkout can run the TypeScript entrypoint through Bun before building.
      }
      const child = spawn(executable, [entrypoint, "apps", "list", "--json"], {
        cwd,
        env: { ...process.env, OTA_API_URL: `http://127.0.0.1:${address.port}`, OTA_TOKEN: "integration-token" },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; });
      child.stderr.setEncoding("utf8").on("data", (chunk: string) => { stderr += chunk; });
      const [exitCode] = await once(child, "close") as [number | null];
      expect(exitCode).toBe(0);
      expect(stderr).toBe("");
      const result = JSON.parse(stdout);
      expect(result.data.applications[0].name).toBe("Local Mock App");
      expect(result.data.nextCursor).toBe("next-page");
      expect(stdout).not.toContain("integration-token");
    } finally {
      server.close();
    }
  });
});
