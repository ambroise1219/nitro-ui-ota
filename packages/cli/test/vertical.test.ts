import { afterEach, describe, expect, it } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, writeFile, symlink, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { createRuntimeDescriptor, type RuntimeDescriptor } from "@ota/nitroui-adapter";
import { hashBytes, signPayload, verifyPayload } from "@ota/security";
import { runCli, type CliRuntime } from "../src/cli.js";

const APP = "123e4567-e89b-42d3-a456-426614174000";
const CHANNEL = "123e4567-e89b-42d3-a456-426614174001";
const ID = "123e4567-e89b-42d3-a456-426614174002";
const RELEASE = "rel_example123";
const PREVIOUS = "rel_previous123";
const NOW = "2026-12-10T12:00:00Z";
const TOKEN = "mock-admin-secret-token";
const URL = "https://ota.example.test";
const PREFIX = `/api/v1/admin/applications/${APP}`;
const folders: string[] = [];

async function folder() {
  const path = await mkdtemp(join(tmpdir(), "ota-cli-vertical-"));
  folders.push(path);
  return path;
}
afterEach(async () => { await Promise.all(folders.splice(0).map(p => rm(p, { recursive: true, force: true }))); });

async function runtimeDescriptor() {
  const fixture = JSON.parse(await readFile(new globalThis.URL("../../nitro-adapter/test/fixtures/runtime-input.json", import.meta.url), "utf8")) as Omit<RuntimeDescriptor, "fingerprint">;
  return createRuntimeDescriptor({ ...fixture, application: { ...fixture.application, id: APP } });
}

function cli(cwd: string, fetcher?: typeof fetch, extraEnv: Record<string,string> = {}) {
  const output: string[] = [], errors: string[] = [];
  const runtime: CliRuntime = {
    cwd, nodeVersion: "v22.20.0", env: { OTA_API_URL: URL, OTA_TOKEN: TOKEN, ...extraEnv },
    stdout: s => output.push(s), stderr: s => errors.push(s),
    fetch: fetcher ?? (async () => { throw new Error("Unexpected network"); }) as typeof fetch,
  };
  return { runtime, output, errors, json: () => JSON.parse(output.join("")) };
}

function mockJson(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
}

describe("vertical CLI", () => {
  it("signs runtime provenance offline and registers the exact envelope without sending a private key", async () => {
    const cwd = await folder();
    const descriptor = await runtimeDescriptor();
    await writeFile(join(cwd, "runtime.json"), JSON.stringify(descriptor));
    const keys = generateKeyPairSync("ed25519");
    const pem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    await writeFile(join(cwd, "provenance-key.pem"), pem, { mode: 0o600 });
    const signer = cli(cwd, undefined, { OTA_BUILD_SIGNING_KEY_FILE: "provenance-key.pem" });
    expect(await runCli(["runtime", "sign", "runtime.json", "build-ci", "envelope.json", "--json"], signer.runtime)).toBe(0);
    const envelope = JSON.parse(await readFile(join(cwd, "envelope.json"), "utf8"));
    const { signature, ...payload } = envelope;
    expect(payload).toEqual({ schemaVersion: 1, applicationId: APP, runtime: descriptor, keyId: "build-ci" });
    expect(verifyPayload(payload, signature, new Map([["build-ci", keys.publicKey]]))).toBe(true);
    expect(signer.output.join("")).not.toContain("PRIVATE KEY");
    expect(await runCli(["runtime", "sign", "runtime.json", "build-ci", "envelope.json"], cli(cwd, undefined, { OTA_BUILD_SIGNING_KEY_FILE: "provenance-key.pem" }).runtime)).toBe(9);
    let count = 0;
    const registration = cli(cwd, (async (url, init) => {
      count++;
      expect(String(url)).toBe(URL + PREFIX + "/runtimes");
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
      expect(JSON.parse(String(init?.body))).toEqual({ descriptor: envelope });
      expect(String(init?.body)).not.toContain("PRIVATE KEY");
      return mockJson({
        id: ID, applicationId: APP, platform: descriptor.platform.os, fingerprint: descriptor.fingerprint,
        bundleFormat: descriptor.runtime.bundleFormat, frameworkId: descriptor.runtime.hermes.frameworkId,
        descriptor: {}, createdAt: NOW,
      }, 201);
    }) as typeof fetch);
    expect(await runCli(["runtime", "register", "envelope.json", "--json"], registration.runtime)).toBe(0);
    expect(count).toBe(1);
    expect(registration.json().data.fingerprint).toBe(descriptor.fingerprint);
    await writeFile(join(cwd, "invalid-envelope.json"), JSON.stringify({ ...envelope, applicationId: CHANNEL }));
    expect(await runCli(["runtime", "register", "invalid-envelope.json"], registration.runtime)).toBe(9);
    expect(count).toBe(1);
  });

  it("rejects private keys in config and insecure or symlinked provenance key files", async () => {
    const cwd = await folder();
    const descriptor = await runtimeDescriptor();
    await writeFile(join(cwd, "runtime.json"), JSON.stringify(descriptor));
    const keys = generateKeyPairSync("ed25519");
    const privatePem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicPem = keys.publicKey.export({ type: "spki", format: "pem" }).toString();
    await writeFile(join(cwd, "insecure.pem"), privatePem, { mode: 0o644 });
    await writeFile(join(cwd, "secure.pem"), privatePem, { mode: 0o600 });
    await symlink(join(cwd, "secure.pem"), join(cwd, "link.pem"));
    for (const file of ["insecure.pem", "link.pem"]) {
      const io = cli(cwd, undefined, { OTA_BUILD_SIGNING_KEY_FILE: file });
      expect(await runCli(["runtime", "sign", "runtime.json", "ci", "envelope.json", "--json"], io.runtime)).toBe(9);
      expect(io.output.join("")).not.toContain(privatePem);
    }
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: { ci: publicPem + privatePem } } }));
    const io = cli(cwd);
    expect(await runCli(["doctor", "--json"], io.runtime)).toBe(3);
    expect(io.output.join("")).not.toContain("PRIVATE KEY");
  });

  it("packs HBC, creates and uploads release, verifies server signature and atomically saves manifest", async () => {
    const cwd = await folder();
    const descriptor = await runtimeDescriptor();
    const buildDir = join(cwd, "build");
    const releaseDir = join(cwd, "release");
    await mkdir(buildDir);
    const bundle = Buffer.alloc(24);
    bundle.writeBigUInt64LE(0x1f1903c103bc1fc6n, 0);
    bundle.writeUInt32LE(descriptor.runtime.hermes.bytecodeVersion, 8);
    bundle.write("fixture", 12);
    await writeFile(join(buildDir, "main.hbc"), bundle);
    await writeFile(join(buildDir, "runtime.json"), JSON.stringify(descriptor));
    await writeFile(join(buildDir, "runtime.fingerprint"), descriptor.fingerprint + "\n");
    const pack = cli(cwd);
    expect(await runCli(["release", "prepare", "build", "release", "--json"], pack.runtime)).toBe(0);
    const artifact = pack.json().data.artifact;
    const digest = hashBytes(bundle);
    expect(artifact.path).toBe(`sha256/${digest.sha256.slice(0,2)}/${digest.sha256}`);
    expect(await readFile(join(releaseDir, artifact.path))).toEqual(bundle);
    const key = generateKeyPairSync("ed25519");
    const publicPem = key.publicKey.export({ type: "spki", format: "pem" }).toString();
    await writeFile(join(cwd, "ota.config.json"), JSON.stringify({ version: 1, release: { publicKeys: { "release-ci": publicPem } } }));
    const payload = {
      schemaVersion: 1, releaseId: RELEASE, application: { publicId: "app_pub_1234567890abcdef", platform: descriptor.platform.os },
      runtime: { fingerprint: descriptor.fingerprint, bundleFormat: descriptor.runtime.bundleFormat, frameworkId: descriptor.runtime.hermes.frameworkId },
      artifacts: [artifact], createdAt: NOW, source: { commit: "deadbeef", buildId: "build-1" }, keyId: "release-ci",
    };
    const manifest = { ...payload, signature: signPayload(payload, "release-ci", key.privateKey) };
    let requests = 0;
    const fetcher = (async (url, init) => {
      requests++;
      const endpoint = new globalThis.URL(String(url)).pathname;
      if (endpoint === PREFIX + "/releases") {
        expect(init?.method).toBe("POST");
        expect(JSON.parse(String(init?.body))).toEqual({ platform: descriptor.platform.os, runtimeFingerprint: descriptor.fingerprint, sourceCommit: "deadbeef", buildId: "build-1" });
        return mockJson({ id: ID, releaseId: RELEASE, applicationId: APP, platform: descriptor.platform.os, runtimeFingerprint: descriptor.fingerprint, bundleFormat: descriptor.runtime.bundleFormat, status: "draft", createdAt: NOW }, 201);
      }
      if (endpoint === PREFIX + `/releases/${RELEASE}/artifacts/${digest.sha256}`) {
        expect(init?.method).toBe("PUT");
        const headers = new Headers(init?.headers);
        expect(headers.get("content-type")).toBe("application/octet-stream");
        expect(headers.get("x-ota-artifact-kind")).toBe("bundle");
        expect(headers.get("x-ota-artifact-size")).toBe(String(bundle.length));
        expect(headers.get("x-ota-artifact-content-type")).toBe("application/vnd.hermes.bytecode");
        expect(Buffer.from(init?.body as Uint8Array)).toEqual(bundle);
        return mockJson(artifact, 201);
      }
      if (endpoint === PREFIX + `/releases/${RELEASE}/validate`) {
        expect(init?.method).toBe("POST");
        expect(JSON.parse(String(init?.body))).toEqual({});
        return mockJson(manifest);
      }
      throw new Error("Unexpected route");
    }) as typeof fetch;
    const create = cli(cwd, fetcher);
    expect(await runCli(["release", "create", APP, "build/runtime.json", "deadbeef", "build-1", "--json"], create.runtime)).toBe(0);
    expect(create.json().data.releaseId).toBe(RELEASE);
    expect(await runCli(["release", "upload", APP, RELEASE, join("release", artifact.path), "bundle", "application/vnd.hermes.bytecode"], cli(cwd, fetcher).runtime)).toBe(0);
    const finalize = cli(cwd, fetcher);
    expect(await runCli(["release", "finalize", APP, RELEASE, "release", "--json"], finalize.runtime)).toBe(0);
    expect(finalize.json().data.signature).toBe("verified");
    expect(JSON.parse(await readFile(join(releaseDir, "manifest.json"), "utf8"))).toEqual(manifest);
    expect(await runCli(["release", "validate", "release"], cli(cwd).runtime)).toBe(0);
    expect(await runCli(["release", "finalize", APP, RELEASE, "release"], cli(cwd, fetcher).runtime)).toBe(9);
    expect(requests).toBe(3);
    const broken = join(cwd, "broken");
    await mkdir(dirname(join(broken, artifact.path)), { recursive: true });
    await writeFile(join(broken, artifact.path), Buffer.alloc(bundle.length, 0xff));
    expect(await runCli(["release", "finalize", APP, RELEASE, "broken"], cli(cwd, fetcher).runtime)).toBe(9);
    expect(await stat(join(broken, "manifest.json")).catch(() => null)).toBeNull();
  });

  it("calls exact channel, rollout, rollback, history and metrics routes and refuses invalid inputs", async () => {
    const cwd = await folder();
    const channel = { id: CHANNEL, applicationId: APP, platform: "ios", environment: "staging", name: "preview", createdAt: NOW };
    const deployment = { id: ID, deploymentId: "dep_example123", applicationId: APP, channelId: CHANNEL, releaseId: RELEASE, sequence: 1, status: "active", rolloutPercentage: 10, rolloutPaused: false, createdAt: NOW };
    const release = { id: ID, releaseId: RELEASE, applicationId: APP, platform: "ios", runtimeFingerprint: "sha256:" + "a".repeat(64), bundleFormat: "hermes-hbc-v1", status: "ready", createdAt: NOW };
    const cases = [
      { args: ["release","list",APP], method: "GET", path: "/releases", body: undefined, result: { items: [release] } },
      { args: ["channels","list",APP], method: "GET", path: "/channels", body: undefined, result: { items: [channel] } },
      { args: ["channels","create",APP,"ios","staging","preview"], method: "POST", path: "/channels", body: { platform: "ios", environment: "staging", name: "preview" }, result: channel },
      { args: ["channels","publish",APP,CHANNEL,RELEASE,"10","internal","bug-fix"], method: "POST", path: `/channels/${CHANNEL}/publish`, body: { releaseId: RELEASE, rolloutPercentage: 10, distributionProfile: "internal", changeClass: "bug-fix" }, result: deployment },
      { args: ["rollout","set",APP,CHANNEL,"50","true"], method: "PATCH", path: `/channels/${CHANNEL}/rollout`, body: { rolloutPercentage: 50, rolloutPaused: true }, result: { ...deployment, sequence: 2, rolloutPercentage: 50, rolloutPaused: true } },
      { args: ["rollback",APP,CHANNEL,PREVIOUS], method: "POST", path: `/channels/${CHANNEL}/rollback`, body: { releaseId: PREVIOUS }, result: { ...deployment, sequence: 3, releaseId: PREVIOUS, rolloutPercentage: 100 } },
      { args: ["channels","deployments",APP,CHANNEL], method: "GET", path: `/channels/${CHANNEL}/deployments`, body: undefined, result: { items: [deployment] } },
      { args: ["channels","metrics",APP,CHANNEL], method: "GET", path: `/channels/${CHANNEL}/metrics`, body: undefined, result: { counts: { startup_confirmed: 3 } } },
    ];
    for (const c of cases) {
      let called = 0;
      const io = cli(cwd, (async (url, init) => {
        called++;
        expect(String(url)).toBe(URL + PREFIX + c.path);
        expect(init?.method).toBe(c.method);
        expect(init?.body === undefined ? undefined : JSON.parse(String(init.body))).toEqual(c.body);
        expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
        return mockJson(c.result);
      }) as typeof fetch);
      expect(await runCli([...c.args, "--json"], io.runtime)).toBe(0);
      expect(called).toBe(1);
      expect(io.json().data).toEqual(c.result);
    }
    let calls = 0;
    const invalid = cli(cwd, (async () => { calls++; return mockJson({}); }) as typeof fetch);
    expect(await runCli(["rollout","set",APP,CHANNEL,"101","false"], invalid.runtime)).toBe(2);
    expect(await runCli(["channels","publish",APP,CHANNEL,RELEASE,"1","not-a-profile","bug-fix"], invalid.runtime)).toBe(2);
    expect(await runCli(["channels","list","../wrong"], invalid.runtime)).toBe(2);
    expect(calls).toBe(0);
  });
});
