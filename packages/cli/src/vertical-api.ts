import {
  ArtifactSchema, ChannelSchema, DeploymentSchema, ReleaseSchema, RuntimeProfileSchema,
  IdentifierSchema, ReleaseIdSchema, PlatformSchema, EnvironmentSchema, SlugSchema,
  DistributionProfileSchema, ChangeClassSchema, ClientEventTypeSchema,
  type Artifact, type Release, type Channel, type Deployment, type RuntimeProfile,
} from "@ota/protocol";
import { adminRequest, type ApiRuntime } from "./api.js";
import { CliError, EXIT_CODES, isRecord, redactValue } from "./errors.js";
import { artifactForBytes, readRegularFile, MAX_ARTIFACT_BYTES, type RuntimeProvenance } from "./local.js";
import { parseSignedManifest } from "./release.js";
import type { RuntimeDescriptor } from "@ota/nitroui-adapter";

type Schema<T> = { safeParse(value: unknown): { success: true; data: T } | { success: false } };

function input<T>(schema: Schema<T>, value: unknown, label: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new CliError("USAGE", `Invalid ${label}.`, EXIT_CODES.usage);
  return result.data;
}

function response<T>(schema: Schema<T>, value: unknown, label: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new CliError("API_ERROR", `Admin API returned an invalid ${label} response.`, EXIT_CODES.api);
  return result.data;
}

function requireMatch(condition: boolean, label: string): void {
  if (!condition) throw new CliError("API_ERROR", `Admin API returned a mismatched ${label}.`, EXIT_CODES.api);
}

function appPath(app: string): string {
  return `api/v1/admin/applications/${input(IdentifierSchema, app, "application UUID")}`;
}
function releasePath(app: string, release: string): string {
  return `${appPath(app)}/releases/${input(ReleaseIdSchema, release, "release ID")}`;
}
function channelPath(app: string, channel: string): string {
  return `${appPath(app)}/channels/${input(IdentifierSchema, channel, "channel UUID")}`;
}
function percentage(value: string): number {
  if (!/^(?:0|[1-9]\d{0,2})$/.test(value) || Number(value) > 100) throw new CliError("USAGE", "Rollout percentage must be an integer from 0 to 100.", EXIT_CODES.usage);
  return Number(value);
}
function bounded(value: string, label: string): string {
  if (!value.trim() || value.length > 128 || /[\x00-\x1f\x7f]/.test(value)) throw new CliError("USAGE", `Invalid ${label} (maximum 128 characters).`, EXIT_CODES.usage);
  return value;
}

async function request(runtime: ApiRuntime, method: "GET" | "POST" | "PATCH", path: string, body?: unknown) {
  return adminRequest(runtime, method, path, body, { rawResponse: true });
}

function collection<T>(schema: Schema<T>, value: unknown, name: string): T[] {
  if (!isRecord(value) || !Array.isArray(value.items)) throw new CliError("API_ERROR", `Admin API returned an invalid ${name} collection.`, EXIT_CODES.api);
  return value.items.map(item => response(schema, item, name));
}

export async function registerRuntime(runtime: ApiRuntime, envelope: RuntimeProvenance): Promise<RuntimeProfile> {
  const result = response(RuntimeProfileSchema, await request(runtime, "POST", `${appPath(envelope.applicationId)}/runtimes`, { descriptor: envelope }), "runtime profile");
  requireMatch(result.applicationId === envelope.applicationId && result.platform === envelope.runtime.platform.os &&
    result.fingerprint === envelope.runtime.fingerprint && result.frameworkId === envelope.runtime.runtime.hermes.frameworkId &&
    result.bundleFormat === envelope.runtime.runtime.bundleFormat, "runtime profile");
  return result;
}

export async function createRelease(runtime: ApiRuntime, app: string, descriptor: RuntimeDescriptor, sourceCommit: string, buildId: string): Promise<Release> {
  const path = `${appPath(app)}/releases`;
  if (descriptor.application.id !== app) throw new CliError("RUNTIME_DESCRIPTOR_INVALID", "runtime.application.id must match the internal application UUID.", EXIT_CODES.validation);
  const body = {
    platform: descriptor.platform.os, runtimeFingerprint: descriptor.fingerprint,
    sourceCommit: bounded(sourceCommit, "source commit"), buildId: bounded(buildId, "build ID"),
  };
  const result = response(ReleaseSchema, await request(runtime, "POST", path, body), "release");
  requireMatch(result.applicationId === app && result.platform === body.platform && result.runtimeFingerprint === body.runtimeFingerprint &&
    result.bundleFormat === descriptor.runtime.bundleFormat, "release");
  return result;
}

export async function uploadReleaseArtifact(runtime: ApiRuntime, app: string, release: string, file: string, kind: string, contentType: string): Promise<Artifact> {
  const path = releasePath(app, release);
  const bytes = await readRegularFile(file, MAX_ARTIFACT_BYTES);
  const artifact = artifactForBytes(bytes, kind, contentType);
  const result = response(ArtifactSchema, await adminRequest(runtime, "PUT", `${path}/artifacts/${artifact.sha256}`, undefined, {
    binary: new Uint8Array(bytes),
    headers: {
      "x-ota-artifact-kind": artifact.kind,
      "x-ota-artifact-size": String(artifact.size),
      "x-ota-artifact-content-type": artifact.contentType,
    },
    rawResponse: true,
  }), "artifact");
  requireMatch(result.sha256 === artifact.sha256 && result.size === artifact.size && result.kind === artifact.kind &&
    result.contentType === artifact.contentType && result.path === artifact.path, "artifact");
  return result;
}

export async function finalizeRelease(runtime: ApiRuntime, app: string, release: string) {
  const manifest = parseSignedManifest(await request(runtime, "POST", `${releasePath(app, release)}/validate`, {}));
  requireMatch(manifest.releaseId === release, "release manifest");
  return manifest;
}

export async function listReleases(runtime: ApiRuntime, app: string) {
  const items = collection(ReleaseSchema, await request(runtime, "GET", `${appPath(app)}/releases`), "releases");
  requireMatch(items.every(item => item.applicationId === app), "release collection");
  return { items };
}

export async function listChannels(runtime: ApiRuntime, app: string) {
  const items = collection(ChannelSchema, await request(runtime, "GET", `${appPath(app)}/channels`), "channels");
  requireMatch(items.every(item => item.applicationId === app), "channel collection");
  return { items };
}

export async function createChannel(runtime: ApiRuntime, app: string, platform: string, environment: string, name: string): Promise<Channel> {
  const path = `${appPath(app)}/channels`;
  const body = { platform: input(PlatformSchema, platform, "platform"), environment: input(EnvironmentSchema, environment, "environment"), name: input(SlugSchema, name, "channel name") };
  const result = response(ChannelSchema, await request(runtime, "POST", path, body), "channel");
  requireMatch(result.applicationId === app && result.platform === body.platform && result.environment === body.environment && result.name === body.name, "channel");
  return result;
}

function matchDeployment(value: unknown, app: string, channel: string, release?: string): Deployment {
  const result = response(DeploymentSchema, value, "deployment");
  requireMatch(result.applicationId === app && result.channelId === channel && (release === undefined || result.releaseId === release), "deployment");
  return result;
}

export async function publishChannel(runtime: ApiRuntime, app: string, channel: string, release: string, rollout: string, profile: string, changeClass: string) {
  const path = channelPath(app, channel);
  const body = {
    releaseId: input(ReleaseIdSchema, release, "release ID"),
    rolloutPercentage: percentage(rollout),
    distributionProfile: input(DistributionProfileSchema, profile, "distribution profile"),
    changeClass: input(ChangeClassSchema, changeClass, "change class"),
  };
  const result = matchDeployment(await request(runtime, "POST", `${path}/publish`, body), app, channel, body.releaseId);
  requireMatch(result.rolloutPercentage === body.rolloutPercentage, "deployment rollout percentage");
  return result;
}

export async function setRollout(runtime: ApiRuntime, app: string, channel: string, rollout: string, paused: string) {
  const path = channelPath(app, channel);
  if (paused !== "true" && paused !== "false") throw new CliError("USAGE", "Rollout paused must be true or false.", EXIT_CODES.usage);
  const body = { rolloutPercentage: percentage(rollout), rolloutPaused: paused === "true" };
  const result = matchDeployment(await request(runtime, "PATCH", `${path}/rollout`, body), app, channel);
  requireMatch(result.rolloutPercentage === body.rolloutPercentage && result.rolloutPaused === body.rolloutPaused, "rollout");
  return result;
}

export async function rollbackChannel(runtime: ApiRuntime, app: string, channel: string, release: string) {
  const path = channelPath(app, channel);
  const body = { releaseId: input(ReleaseIdSchema, release, "release ID") };
  return matchDeployment(await request(runtime, "POST", `${path}/rollback`, body), app, channel, body.releaseId);
}

export async function listDeployments(runtime: ApiRuntime, app: string, channel: string) {
  const items = collection(DeploymentSchema, await request(runtime, "GET", `${channelPath(app, channel)}/deployments`), "deployments");
  requireMatch(items.every(item => item.applicationId === app && item.channelId === channel), "deployment collection");
  return { items };
}

export async function channelMetrics(runtime: ApiRuntime, app: string, channel: string) {
  const result = await request(runtime, "GET", `${channelPath(app, channel)}/metrics`);
  if (!isRecord(result) || !isRecord(result.counts) ||
    Object.keys(result).length !== 1 ||
    Object.entries(result.counts).some(([event, count]) => !ClientEventTypeSchema.safeParse(event).success || typeof count !== "number" || !Number.isSafeInteger(count) || count < 0)) {
    throw new CliError("API_ERROR", "Admin API returned invalid channel metrics.", EXIT_CODES.api);
  }
  return redactValue(result, runtime.env.OTA_TOKEN?.trim());
}
