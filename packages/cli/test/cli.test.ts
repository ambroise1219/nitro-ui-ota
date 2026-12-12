import { afterEach, describe, expect, it } from "bun:test";
import { createServer, type AddressInfo } from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants } from "node:fs";
import { access, mkdtemp, mkdir, open, rename, rm, symlink, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { canonicalizeJson, hashBytes, signPayload } from "@ota/security";
import { createRuntimeDescriptor, type RuntimeDescriptor } from "@ota/nitroui-adapter";
import { runCli, type CliRuntime } from "../src/cli.js";
import { parseJsonUniqueKeys } from "../src/json.js";
import { hashOpenedArtifact } from "../src/release.js";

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

const runtimeInput = JSON.parse(readFileSync(new URL("../../nitro-adapter/test/fixtures/runtime-input.json", import.meta.url), "utf8")) as Omit<RuntimeDescriptor, "fingerprint">;

function sampleRuntimeDescriptor(): RuntimeDescriptor {
  return createRuntimeDescriptor(runtimeInput);
}

function signedRelease(artifact: Buffer) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const digest = hashBytes(artifact);
  const keyId = "release-key-test";
  const payload = {
    schemaVersion: 1,
    releaseId: "rel_example123",
    application: { publicId: "app_pub_1234567890abcdef", platform: "ios" },
    runtime: {
      fingerprint: `sha256:${"a".repeat(64)}`,
      bundleFormat: "hermes-hbc-v1",
      frameworkId: `sha256:${"b".repeat(64)}`,
    },
    artifacts: [{
      artifactId: `sha256:${digest.sha256}`,
      kind: "bundle",
      sha256: digest.sha256,
      size: digest.size,
      contentType: "application/vnd.hermes.bytecode",
      path: `sha256/${digest.sha256.slice(0, 2)}/${digest.sha256}`,
    }],
    createdAt: "2026-12-10T12:00:00Z",
    source: { commit: "deadbeef", buildId: "build-1" },
    keyId,
  };
  return {
    manifest: { ...payload, signature: signPayload(payload, keyId, privateKey) },
    publicKeys: { [keyId]: publicKey.export({ type: "spki", format: "pem" }).toString() },
    artifactPath: payload.artifacts[0]!.path,
  };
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
    const runtimeRegistration = runtime();
    expect(await runCli(["events", "send"], runtimeRegistration)).toBe(2);
    expect(runtimeRegistration.stderrLines.join("")).toContain("UNSUPPORTED_COMMAND");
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

  it("lists projects using the implemented Control Plane endpoint", async () => {
    let requestUrl = "";
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "project-token" },
      fetch: (async (input) => {
        requestUrl = String(input);
        return new Response(JSON.stringify({ data: [{ id: "project-1", name: "Mobile", slug: "mobile", createdAt: "2026-12-10T12:00:00Z" }], nextCursor: null }), { status: 200 });
      }) as typeof fetch,
    });
    expect(await runCli(["projects", "list", "--json"], io)).toBe(0);
    expect(requestUrl).toBe("https://ota.example.test/api/v1/admin/projects?limit=100");
    expect(JSON.stringify(jsonOutput(io))).toContain('"slug":"mobile"');
  });

  it("creates a project using the implemented Control Plane endpoint", async () => {
    let requestUrl = "";
    let requestBody: unknown;
    const io = runtime({
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "project-token" },
      fetch: (async (input, init) => {
        requestUrl = String(input);
        requestBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ id: "project-2", name: "Mobile", slug: "mobile" }), { status: 201 });
      }) as typeof fetch,
    });
    expect(await runCli(["projects", "create", "Mobile", "mobile", "--json"], io)).toBe(0);
    expect(requestUrl).toBe("https://ota.example.test/api/v1/admin/projects");
    expect(requestBody).toEqual({ name: "Mobile", slug: "mobile" });
    expect(JSON.stringify(jsonOutput(io))).toContain('"id":"project-2"');
  });

  it("creates an application from a strict specification matching the Control Plane schema", async () => {
    const cwd = await temporaryDirectory();
    const specification = {
      projectId: "123e4567-e89b-42d3-a456-426614174000",
      name: "Juridicto",
      slug: "juridicto",
      platforms: [
        { platform: "ios", applicationIdentifier: "com.example.juridicto", attestationConfig: { teamId: "ABCDE12345", appAttestEnvironment: "production" } },
        { platform: "android", applicationIdentifier: "com.example.juridicto", attestationConfig: { signingCertificateSha256: "a".repeat(64) } },
      ],
    };
    await writeFile(join(cwd, "application.json"), JSON.stringify(specification));
    let requestUrl = "";
    let requestBody: unknown;
    const io = runtime({
      cwd,
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "app-token" },
      fetch: (async (input, init) => {
        requestUrl = String(input);
        requestBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ id: "app-1", projectId: specification.projectId, publicId: "app_pub_1234567890abcdef", name: "Juridicto", slug: "juridicto", platforms: ["ios", "android"] }), { status: 201 });
      }) as typeof fetch,
    });
    expect(await runCli(["apps", "create", "application.json", "--json"], io)).toBe(0);
    expect(requestUrl).toBe("https://ota.example.test/api/v1/admin/applications");
    expect(requestBody).toEqual(specification);
    expect(JSON.stringify(jsonOutput(io))).toContain("app_pub_1234567890abcdef");
  });

  it("passes attestationMode through, and refuses an unknown mode before any request", async () => {
    const cwd = await temporaryDirectory();
    const specification = {
      projectId: "123e4567-e89b-42d3-a456-426614174000",
      name: "Juridicto",
      slug: "juridicto",
      platforms: [
        { platform: "android", applicationIdentifier: "com.example.juridicto", attestationConfig: { signingCertificateSha256: "a".repeat(64), attestationMode: "optional" } },
        { platform: "ios", applicationIdentifier: "com.example.juridicto", attestationConfig: { teamId: "ABCDE12345", appAttestEnvironment: "production", attestationMode: "required" } },
      ],
    };
    await writeFile(join(cwd, "application.json"), JSON.stringify(specification));
    let requests = 0;
    let requestBody: unknown;
    const io = runtime({
      cwd,
      env: { OTA_API_URL: "https://ota.example.test", OTA_TOKEN: "app-token" },
      fetch: (async (_input, init) => {
        requests += 1;
        requestBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ id: "app-1", projectId: specification.projectId, publicId: "app_pub_1234567890abcdef", name: "Juridicto", slug: "juridicto", platforms: ["android", "ios"] }), { status: 201 });
      }) as typeof fetch,
    });
    expect(await runCli(["apps", "create", "application.json", "--json"], io)).toBe(0);
    expect(requestBody).toEqual(specification);

    specification.platforms[0]!.attestationConfig.attestationMode = "off";
    await writeFile(join(cwd, "application.json"), JSON.stringify(specification));
    const rejected = runtime({ cwd, env: io.env, fetch: io.fetch });
    expect(await runCli(["apps", "create", "application.json", "--json"], rejected)).not.toBe(0);
    expect(JSON.stringify(jsonOutput(rejected))).toContain("attestationMode must be required or optional");
    expect(requests).toBe(1);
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
    expect(JSON.stringify(jsonOutput(io))).toContain(String(descriptor.fingerprint));
    expect(JSON.stringify(jsonOutput(io))).toContain("com.example.fixture");
  });

  it("rejects a runtime fingerprint mismatch", async () => {
    const cwd = await temporaryDirectory();
    const descriptor = sampleRuntimeDescriptor();
    descriptor.fingerprint = `sha256:${"f".repeat(64)}`;
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify(descriptor));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RUNTIME_DESCRIPTOR_INVALID");
  });

  it("rejects the retired CLI-only runtime descriptor shape", async () => {
    const cwd = await temporaryDirectory();
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify({
      schemaVersion: 1,
      applicationId: "com.example.app",
      platform: "ios",
      architecture: "arm64",
      runtimeFingerprint: `sha256:${"a".repeat(64)}`,
    }));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RUNTIME_DESCRIPTOR_INVALID");
  });

  it("detects changes to nested runtime fields", async () => {
    const cwd = await temporaryDirectory();
    const descriptor = sampleRuntimeDescriptor();
    descriptor.runtime.nitroUI.cliVersion = "0.4.0";
    const path = join(cwd, "runtime.json");
    await writeFile(path, JSON.stringify(descriptor));
    const io = runtime({ cwd });
    expect(await runCli(["runtime", "inspect", path, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("RUNTIME_DESCRIPTOR_INVALID");
  });

  it("uses the shared JCS canonicalizer and rejects duplicate JSON keys", () => {
    expect(() => canonicalizeJson({ architecture: String.fromCharCode(0xd800) })).toThrow("unpaired UTF-16 surrogate");
    expect(() => canonicalizeJson({ architecture: "valid", nested: undefined })).toThrow("not valid JSON");
    expect(() => parseJsonUniqueKeys('{"runtime":1,"runtime":2}')).toThrow("duplicate key");
  });

  it("verifies the signed protocol v1 release manifest and hashes its content-addressed artifact", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    const artifact = Buffer.from("example HBC bytes");
    const signed = signedRelease(artifact);
    const artifactPath = join(releaseDirectory, signed.artifactPath);
    await mkdir(dirname(artifactPath), { recursive: true });
    await writeFile(artifactPath, artifact);
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(signed.manifest));
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: signed.publicKeys } }));
    const valid = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], valid)).toBe(0);
    expect(JSON.stringify(jsonOutput(valid))).toContain('"verified":true');
    expect(JSON.stringify(jsonOutput(valid))).toContain('"signature":"verified"');

    await writeFile(artifactPath, Buffer.from("tampered HBC bytes"));
    const invalid = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], invalid)).toBe(9);
    expect(JSON.stringify(jsonOutput(invalid))).toContain("Artifact size mismatch");
  });

  it("rejects a modified manifest and untrusted release signing keys", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    await mkdir(releaseDirectory);
    const artifact = Buffer.from("signed bundle");
    const signed = signedRelease(artifact);
    const artifactPath = join(releaseDirectory, signed.artifactPath);
    await mkdir(dirname(artifactPath), { recursive: true });
    await writeFile(artifactPath, artifact);
    const manifest = { ...signed.manifest, releaseId: "rel_modified123" };
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(manifest));
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: signed.publicKeys } }));
    const modified = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], modified)).toBe(9);
    expect(JSON.stringify(jsonOutput(modified))).toContain("signature is invalid");

    const unknownKey = runtime({
      cwd,
      env: {},
    });
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(signed.manifest));
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: { "other-release-key": signed.publicKeys["release-key-test"] } } }));
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], unknownKey)).toBe(9);
    expect(JSON.stringify(jsonOutput(unknownKey))).toContain("keyId is not trusted");
  });

  it("rejects missing keys, private keys and artifact symlinks outside the release directory", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    await mkdir(releaseDirectory);
    const artifact = Buffer.from("outside artifact");
    const signed = signedRelease(artifact);
    const artifactPath = join(releaseDirectory, signed.artifactPath);
    await mkdir(dirname(artifactPath), { recursive: true });
    const outsidePath = join(cwd, "outside.hbc");
    await writeFile(outsidePath, artifact);
    await symlink(outsidePath, artifactPath);
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(signed.manifest));

    const noKeys = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], noKeys)).toBe(9);
    expect(JSON.stringify(jsonOutput(noKeys))).toContain("release.publicKeys");

    const privateKey = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: { "release-key-test": privateKey } } }));
    const privateKeyConfig = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], privateKeyConfig)).toBe(3);
    expect(JSON.stringify(jsonOutput(privateKeyConfig))).toContain("SPKI public key PEM");

    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: signed.publicKeys } }));
    const symlinked = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], symlinked)).toBe(9);
    expect(JSON.stringify(jsonOutput(symlinked))).toContain("resolves outside the release directory");
  });

  it("requires a detached signature on every release manifest", async () => {
    const cwd = await temporaryDirectory();
    const releaseDirectory = join(cwd, "release");
    await mkdir(releaseDirectory);
    const signed = signedRelease(Buffer.from("signed bundle"));
    const { signature: _signature, ...unsignedManifest } = signed.manifest;
    await writeFile(join(releaseDirectory, "manifest.json"), JSON.stringify(unsignedManifest));
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: signed.publicKeys } }));
    const io = runtime({ cwd });
    expect(await runCli(["release", "validate", releaseDirectory, "--json"], io)).toBe(9);
    expect(JSON.stringify(jsonOutput(io))).toContain("detached signature");
  });

  it("hashes the already-opened artifact descriptor after its path is replaced", async () => {
    const cwd = await temporaryDirectory();
    const path = join(cwd, "artifact.hbc");
    const movedPath = join(cwd, "artifact-original.hbc");
    const original = Buffer.from("the inode that was opened and fstat'd");
    await writeFile(path, original);
    const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const info = await handle.stat();
      await rename(path, movedPath);
      await writeFile(path, Buffer.from("replacement file at the original path"));
      const digest = await hashOpenedArtifact(handle, info.size);
      expect(digest.size).toBe(original.byteLength);
      expect(digest.sha256).toBe(hashBytes(original).sha256);
    } finally {
      await handle.close();
    }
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
