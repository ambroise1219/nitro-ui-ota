import { resolve } from "node:path";
import { loadConfig, resolveConfigPath, type LoadedConfig } from "./config.js";
import {
  createApplication,
  createProject,
  listApplications,
  listProjects,
  readCreateApplicationInput,
  validateApiBaseUrl,
  validateCreateProjectInput,
} from "./api.js";
import { CliError, EXIT_CODES, asCliError, redactText, redactValue } from "./errors.js";
import { inspectRuntimeDescriptor, readValidatedRuntimeDescriptor } from "./runtime-descriptor.js";
import { importReleasePublicKeys, saveVerifiedManifest, validateRelease } from "./release.js";
import { buildLocalOta, prepareLocalRelease, readRuntimeProvenance, signRuntimeProvenance } from "./local.js";
import {
  registerRuntime, createRelease, uploadReleaseArtifact, finalizeRelease, listReleases,
  listChannels, createChannel, publishChannel, setRollout, rollbackChannel, listDeployments, channelMetrics,
} from "./vertical-api.js";
import { lstat, stat } from "node:fs/promises";

export interface CliRuntime {
  cwd: string;
  env: Record<string, string | undefined>;
  nodeVersion: string;
  bunVersion?: string;
  fetch: typeof fetch;
  stdout: (value: string) => void;
  stderr: (value: string) => void;
}

interface ParsedArguments { args: string[]; json: boolean; config?: string }

function parseArguments(argv: string[]): ParsedArguments {
  const args: string[] = [];
  let json = false;
  let config: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--json") json = true;
    else if (argument === "--config") {
      const next = argv[index + 1];
      if (!next || next.startsWith("--")) throw new CliError("USAGE", "--config requires a file path.", EXIT_CODES.usage);
      config = next;
      index += 1;
    } else if (argument.startsWith("--config=")) {
      config = argument.slice("--config=".length);
      if (!config) throw new CliError("USAGE", "--config requires a file path.", EXIT_CODES.usage);
    } else args.push(argument);
  }
  return { args, json, config };
}

function writeSuccess(runtime: CliRuntime, json: boolean, command: string, data: unknown, human: string): void {
  runtime.stdout(json ? `${JSON.stringify({ ok: true, command, data: redactValue(data, runtime.env.OTA_TOKEN?.trim()) }, null, 2)}\n` : `${human}\n`);
}

function writeFailure(runtime: CliRuntime, json: boolean, command: string, error: CliError): void {
  const safeMessage = redactText(error.message, runtime.env.OTA_TOKEN?.trim());
  const payload = { ok: false, command, error: { code: error.code, message: safeMessage, ...(error.details ? { details: redactValue(error.details, runtime.env.OTA_TOKEN?.trim()) } : {}) } };
  if (json) runtime.stdout(`${JSON.stringify(payload, null, 2)}\n`);
  else runtime.stderr(`Error [${error.code}]: ${safeMessage}\n`);
}

function helpText(): string {
  return [
    "OTA CLI — open-source OTA platform tools", "", "Usage:",
    "  ota [--json] [--config <path>] <command>", "", "Commands:",
    "  doctor                         Check config, runtime and environment",
    "  projects list                  List projects from the Admin API",
    "  projects create <name> <slug>  Create a project in the organization",
    "  apps list                      List applications from the Admin API",
    "  apps create <spec.json>        Create an application and its platform identities",
    "  runtime inspect [runtime.json] Validate the NitroUI runtime.json descriptor",
    "  runtime sign <runtime.json> <key-id> <envelope.json>  Sign build provenance offline",
    "  runtime register <envelope.json>  Register signed runtime provenance",
    "  build <project-root> <target-runtime.json> <output-dir>  Build a compatible NitroUI OTA (Bun)",
    "  release prepare <build-dir> <release-dir>  Pack HBC into a new content-addressed release",
    "  release create <app-uuid> <runtime.json> <source-commit> <build-id>",
    "  release list <app-uuid>",
    "  release upload <app-uuid> <release-id> <file> <kind> <content-type>",
    "  release finalize <app-uuid> <release-id> <release-dir>  Request server signature and verify local release",
    "  release validate [directory]  Verify a signed manifest and local artifacts",
    "  channels list <app-uuid>",
    "  channels create <app-uuid> <platform> <environment> <name>",
    "  channels publish <app-uuid> <channel-uuid> <release-id> <percentage> <profile> <change-class>",
    "  channels deployments <app-uuid> <channel-uuid>",
    "  channels metrics <app-uuid> <channel-uuid>",
    "  rollout set <app-uuid> <channel-uuid> <percentage> <true|false>",
    "  rollback <app-uuid> <channel-uuid> <release-id>",
    "",
    "Not available yet:",
    "  login/logout, release inspect/publish (publish via channels publish),",
    "  signing-key administration and client event ingestion (native clients only).",
    "", "Global options:", "  --help                         Show help", "  --version                      Show CLI version",
    "  --json                         Emit machine-readable JSON", "  --config <path>                Use a specific ota.config.json",
    "", "Environment:", "  OTA_API_URL                    Admin API base URL (HTTPS required outside localhost)",
    "  OTA_TOKEN                      Admin API bearer token (never persisted or displayed)",
    "  OTA_TIMEOUT_MS                 API timeout in milliseconds (default: 10000)",
    "  OTA_BUILD_SIGNING_KEY_FILE      Protected Ed25519 PKCS8 key path for offline runtime sign only",
    "",
    "Release validation:",
    "  Configure release.publicKeys in ota.config.json with trusted Ed25519 SPKI public PEM keys.",
    "  Private keys are rejected in config; release signing is performed by the server.",
  ].join("\n");
}

function compareVersions(left: string, right: string): number {
  const a = left.replace(/^v/, "").split(".").map((part) => Number.parseInt(part, 10) || 0);
  const b = right.replace(/^v/, "").split(".").map((part) => Number.parseInt(part, 10) || 0);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

type CheckStatus = "ok" | "missing" | "invalid";
interface DoctorCheck { name: string; status: CheckStatus; message: string }

async function runDoctor(runtime: CliRuntime, configArgument: string | undefined): Promise<{ checks: DoctorCheck[]; ok: boolean; exitCode: number }> {
  const checks: DoctorCheck[] = [];
  let config: LoadedConfig | null = null;
  let configInvalid = false;
  try {
    config = await loadConfig(configArgument, runtime.cwd);
    checks.push({ name: "config", status: config ? "ok" : "missing", message: config ? `Valid version 1 config: ${config.path}` : "ota.config.json not found (optional; defaults are available)." });
  } catch (error) {
    configInvalid = true;
    checks.push({ name: "config", status: "invalid", message: error instanceof Error ? error.message : "Configuration could not be read." });
  }

  const runtimeOkay = runtime.bunVersion ? compareVersions(runtime.bunVersion, "1.4.5") >= 0 : compareVersions(runtime.nodeVersion, "22.0.0") >= 0;
  checks.push({
    name: "runtime", status: runtimeOkay ? "ok" : "invalid",
    message: runtime.bunVersion ? `Bun ${runtime.bunVersion}${runtimeOkay ? "" : " is below the supported 1.4.5 minimum."}` : `Node.js ${runtime.nodeVersion}${runtimeOkay ? "" : " is below the supported 22.0.0 minimum."}`,
  });

  const apiUrl = runtime.env.OTA_API_URL?.trim();
  if (!apiUrl) checks.push({ name: "environment.OTA_API_URL", status: "missing", message: "Required for `ota apps list`." });
  else {
    try { validateApiBaseUrl(apiUrl); checks.push({ name: "environment.OTA_API_URL", status: "ok", message: "Configured (value omitted)." }); }
    catch (error) { checks.push({ name: "environment.OTA_API_URL", status: "invalid", message: error instanceof Error ? error.message : "Invalid URL." }); }
  }
  checks.push({ name: "environment.OTA_TOKEN", status: runtime.env.OTA_TOKEN?.trim() ? "ok" : "missing", message: runtime.env.OTA_TOKEN?.trim() ? "Configured (value never displayed)." : "Required for `ota apps list`; set it in the environment." });

  const timeoutValue = runtime.env.OTA_TIMEOUT_MS;
  if (timeoutValue !== undefined) {
    const timeoutMs = Number(timeoutValue);
    const validTimeout = Number.isInteger(timeoutMs) && timeoutMs >= 100 && timeoutMs <= 120_000;
    checks.push({ name: "environment.OTA_TIMEOUT_MS", status: validTimeout ? "ok" : "invalid", message: validTimeout ? `Configured (${timeoutMs} ms).` : "Must be an integer between 100 and 120000." });
  }

  if (config?.config.runtime?.descriptor) {
    const descriptorPath = resolveConfigPath(config, runtime.cwd, config.config.runtime.descriptor);
    try {
      const descriptor = await inspectRuntimeDescriptor(descriptorPath);
      checks.push({ name: "runtime.descriptor", status: "ok", message: `Valid ${descriptor.platform} descriptor (${descriptor.runtimeFingerprint}).` });
    } catch (error) {
      checks.push({ name: "runtime.descriptor", status: "invalid", message: error instanceof Error ? error.message : "Runtime descriptor is invalid." });
    }
  } else checks.push({ name: "runtime.descriptor", status: "missing", message: "No runtime.descriptor configured; pass a path to `ota runtime inspect`." });

  const ok = checks.every((check) => check.status !== "invalid");
  const exitCode = configInvalid || checks.some((check) => check.name === "environment.OTA_API_URL" && check.status === "invalid") || checks.some((check) => check.name === "environment.OTA_TIMEOUT_MS" && check.status === "invalid")
    ? EXIT_CODES.config
    : !runtimeOkay ? EXIT_CODES.requirement
      : checks.some((check) => check.name === "runtime.descriptor" && check.status === "invalid") ? EXIT_CODES.validation
        : EXIT_CODES.success;
  return { checks, ok, exitCode };
}

function doctorHuman(data: { checks: DoctorCheck[]; ok: boolean }): string {
  const hasMissingRequirements = data.checks.some((check) => check.status === "missing");
  const heading = !data.ok ? "needs attention" : hasMissingRequirements ? "ready with command-specific requirements missing" : "ready";
  return [`Doctor: ${heading}`, ...data.checks.map((check) => `  ${check.status.toUpperCase().padEnd(7)} ${check.name}: ${redactText(check.message)}`)].join("\n");
}

function humanApplications(data: { applications: unknown[]; nextCursor: string | null }): string {
  if (data.applications.length === 0) return "No applications found.";
  const lines = [`Applications (${data.applications.length})`];
  for (const application of data.applications) {
    if (application && typeof application === "object") {
      const record = application as Record<string, unknown>;
      const name = redactText(typeof record.name === "string" ? record.name : "Unnamed application");
      const id = redactText(typeof record.publicId === "string" ? record.publicId : typeof record.id === "string" ? record.id : "ID unavailable");
      lines.push(`  ${name}  ${id}`);
    } else lines.push(`  ${String(application)}`);
  }
  if (data.nextCursor) lines.push("More results are available (pagination cursor returned). Use the Admin API for the next page.");
  return lines.join("\n");
}

function humanProjects(data: { projects: unknown[]; nextCursor: string | null }): string {
  if (data.projects.length === 0) return "No projects found.";
  const lines = [`Projects (${data.projects.length})`];
  for (const project of data.projects) {
    if (project && typeof project === "object") {
      const record = project as Record<string, unknown>;
      const name = redactText(typeof record.name === "string" ? record.name : "Unnamed project");
      const id = redactText(typeof record.id === "string" ? record.id : "ID unavailable");
      const slug = redactText(typeof record.slug === "string" ? record.slug : "slug unavailable");
      lines.push(`  ${name}  ${slug}  ${id}`);
    }
  }
  if (data.nextCursor) lines.push("More results are available (pagination cursor returned). Use the Admin API for the next page.");
  return lines.join("\n");
}

function humanCreatedResource(kind: "Project" | "Application", data: Record<string, unknown>): string {
  return [
    `${kind} created.`,
    ...(typeof data.name === "string" ? [`  Name: ${redactText(data.name)}`] : []),
    ...(typeof data.slug === "string" ? [`  Slug: ${redactText(data.slug)}`] : []),
    ...(typeof data.id === "string" ? [`  ID: ${redactText(data.id)}`] : []),
    ...(typeof data.publicId === "string" ? [`  Public ID: ${redactText(data.publicId)}`] : []),
    ...(Array.isArray(data.platforms) ? [`  Platforms: ${data.platforms.join(", ")}`] : []),
  ].join("\n");
}

function humanRuntime(data: Awaited<ReturnType<typeof inspectRuntimeDescriptor>>): string {
  return [
    `Runtime descriptor: ${redactText(data.path)}`, `  Application: ${redactText(data.applicationId)} (${redactText(data.bundleIdentifier)})`,
    `  Platform: ${data.platform} (${redactText(data.architectures.join(", "))})`,
    `  Minimum OS: ${redactText(data.minimumOsVersion)}`,
    `  Framework: ${data.frameworkId}`, `  Fingerprint: ${data.runtimeFingerprint}`,
    `  Native version: ${data.nativeVersion}`, `  Native build: ${data.nativeBuild}`,
    `  Signing profile: ${data.signingProfile}`,
  ].join("\n");
}

function humanRelease(data: Awaited<ReturnType<typeof validateRelease>>): string {
  return [
    `Release ${redactText(data.releaseId)} is valid.`, `  Application: ${redactText(data.applicationPublicId)} (${data.platform})`,
    `  Runtime: ${data.runtimeFingerprint}`, `  Verified artifacts: ${data.artifactCount}`,
    `  Manifest signature: ${data.signature}`,
    ...data.artifacts.map((artifact) => `  ✓ ${redactText(artifact.file)} (${artifact.size} bytes, sha256:${artifact.sha256})`),
  ].join("\n");
}

function isUnsupportedCommand(args: string[]): boolean {
  const [group, subcommand] = args;
  if (["login", "logout", "deployments", "events"].includes(group ?? "")) return true;
  if (group === "app" && subcommand === "configure") return true;
  if (group === "release" && ["inspect", "publish"].includes(subcommand ?? "")) return true;
  return group === "keys" || group === "signing-keys";
}

export async function runCli(argv: string[], runtime: CliRuntime): Promise<number> {
  let parsed: ParsedArguments | undefined;
  let command = "help";
  try {
    parsed = parseArguments(argv);
    const args = parsed.args;
    if (args.includes("--version")) {
      if (parsed.json) writeSuccess(runtime, true, "version", { version: "0.1.0" }, "0.1.0");
      else runtime.stdout("0.1.0\n");
      return EXIT_CODES.success;
    }
    if (args.includes("--help") || args.length === 0) { runtime.stdout(`${helpText()}\n`); return EXIT_CODES.success; }

    const [group, subcommand, ...rest] = args;
    command = ["apps", "projects", "runtime", "release", "channels", "rollout"].includes(group ?? "") ? `${group} ${subcommand ?? ""}`.trim() : group;

    if (group === "doctor" && subcommand === undefined) {
      const data = await runDoctor(runtime, parsed.config);
      if (parsed.json) runtime.stdout(`${JSON.stringify({ ok: data.ok, command, data }, null, 2)}\n`);
      else runtime.stdout(`${doctorHuman(data)}\n`);
      return data.exitCode;
    }
    if (group === "apps" && subcommand === "list" && rest.length === 0) {
      const data = await listApplications({ env: runtime.env, fetch: runtime.fetch });
      writeSuccess(runtime, parsed.json, command, data, humanApplications(data));
      return EXIT_CODES.success;
    }
    if (group === "projects" && subcommand === "list" && rest.length === 0) {
      const data = await listProjects({ env: runtime.env, fetch: runtime.fetch });
      writeSuccess(runtime, parsed.json, command, data, humanProjects(data));
      return EXIT_CODES.success;
    }
    if (group === "projects" && subcommand === "create" && rest.length === 2) {
      const input = validateCreateProjectInput(rest[0] as string, rest[1] as string);
      const data = await createProject({ env: runtime.env, fetch: runtime.fetch }, input);
      writeSuccess(runtime, parsed.json, command, data, humanCreatedResource("Project", data));
      return EXIT_CODES.success;
    }
    if (group === "apps" && subcommand === "create" && rest.length === 1) {
      const input = await readCreateApplicationInput(resolve(runtime.cwd, rest[0] as string));
      const data = await createApplication({ env: runtime.env, fetch: runtime.fetch }, input);
      writeSuccess(runtime, parsed.json, command, data, humanCreatedResource("Application", data));
      return EXIT_CODES.success;
    }
    if (group === "runtime" && subcommand === "inspect" && rest.length <= 1) {
      const config = await loadConfig(parsed.config, runtime.cwd);
      const descriptor = rest[0] ?? config?.config.runtime?.descriptor;
      if (!descriptor) throw new CliError("USAGE", "Pass a runtime descriptor path or set runtime.descriptor in ota.config.json.", EXIT_CODES.usage);
      const descriptorPath = rest[0] ? resolve(runtime.cwd, descriptor) : resolveConfigPath(config, runtime.cwd, descriptor);
      const data = await inspectRuntimeDescriptor(descriptorPath);
      writeSuccess(runtime, parsed.json, command, data, humanRuntime(data));
      return EXIT_CODES.success;
    }
    const api = { env: runtime.env, fetch: runtime.fetch };
    const path = (value: string) => resolve(runtime.cwd, value);
    const result = (data: unknown, human?: string): number => {
      const safeData = redactValue(data, runtime.env.OTA_TOKEN?.trim());
      writeSuccess(runtime, parsed!.json, command, safeData, human ?? JSON.stringify(safeData, null, 2));
      return EXIT_CODES.success;
    };
    if (group === "runtime" && subcommand === "sign" && rest.length === 3) {
      const keyFile = runtime.env.OTA_BUILD_SIGNING_KEY_FILE;
      return result(await signRuntimeProvenance(path(rest[0]!), rest[1]!, keyFile ? path(keyFile) : undefined, path(rest[2]!)));
    }
    if (group === "runtime" && subcommand === "register" && rest.length === 1) {
      const envelope = await readRuntimeProvenance(path(rest[0]!));
      return result(await registerRuntime(api, envelope));
    }
    if (group === "build" && args.length === 4) {
      return result(await buildLocalOta(path(args[1]!), path(args[2]!), path(args[3]!), runtime.bunVersion));
    }
    if (group === "release" && subcommand === "prepare" && rest.length === 2) {
      return result(await prepareLocalRelease(path(rest[0]!), path(rest[1]!)));
    }
    if (group === "release" && subcommand === "create" && rest.length === 4) {
      return result(await createRelease(api, rest[0]!, await readValidatedRuntimeDescriptor(path(rest[1]!)), rest[2]!, rest[3]!));
    }
    if (group === "release" && subcommand === "list" && rest.length === 1) {
      return result(await listReleases(api, rest[0]!));
    }
    if (group === "release" && subcommand === "upload" && rest.length === 5) {
      return result(await uploadReleaseArtifact(api, rest[0]!, rest[1]!, path(rest[2]!), rest[3]!, rest[4]!));
    }
    if (group === "release" && subcommand === "finalize" && rest.length === 3) {
      const config = await loadConfig(parsed.config, runtime.cwd);
      const keys = config?.config.release?.publicKeys;
      importReleasePublicKeys(keys);
      const directory = path(rest[2]!);
      if (!(await stat(directory).catch(() => null))?.isDirectory()) {
        throw new CliError("RELEASE_INVALID", "Local release directory does not exist.", EXIT_CODES.validation);
      }
      const existing = await lstat(resolve(directory, "manifest.json")).catch(error => {
        if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return null;
        throw new CliError("RELEASE_INVALID", "Local manifest path cannot be accessed.", EXIT_CODES.validation);
      });
      if (existing) throw new CliError("RELEASE_INVALID", "manifest.json already exists; validate it locally instead.", EXIT_CODES.validation);
      const manifest = await finalizeRelease(api, rest[0]!, rest[1]!);
      const token = runtime.env.OTA_TOKEN?.trim();
      if (token && JSON.stringify(manifest).includes(token)) throw new CliError("API_ERROR", "Admin API echoed credentials in the release manifest.", EXIT_CODES.api);
      const verified = await saveVerifiedManifest(directory, manifest, keys);
      return result(verified, humanRelease(verified));
    }
    if (group === "channels" && subcommand === "list" && rest.length === 1) {
      return result(await listChannels(api, rest[0]!));
    }
    if (group === "channels" && subcommand === "create" && rest.length === 4) {
      return result(await createChannel(api, rest[0]!, rest[1]!, rest[2]!, rest[3]!));
    }
    if (group === "channels" && subcommand === "publish" && rest.length === 6) {
      return result(await publishChannel(api, rest[0]!, rest[1]!, rest[2]!, rest[3]!, rest[4]!, rest[5]!));
    }
    if (group === "channels" && subcommand === "deployments" && rest.length === 2) {
      return result(await listDeployments(api, rest[0]!, rest[1]!));
    }
    if (group === "channels" && subcommand === "metrics" && rest.length === 2) {
      return result(await channelMetrics(api, rest[0]!, rest[1]!));
    }
    if (group === "rollout" && subcommand === "set" && rest.length === 4) {
      return result(await setRollout(api, rest[0]!, rest[1]!, rest[2]!, rest[3]!));
    }
    if (group === "rollback" && args.length === 4) {
      return result(await rollbackChannel(api, args[1]!, args[2]!, args[3]!));
    }
    if (group === "release" && subcommand === "validate" && rest.length <= 1) {
      const config = await loadConfig(parsed.config, runtime.cwd);
      const target = rest[0] ?? config?.config.release?.directory;
      if (!target) throw new CliError("USAGE", "Pass a release directory or set release.directory in ota.config.json.", EXIT_CODES.usage);
      const releasePath = rest[0] ? resolve(runtime.cwd, target) : resolveConfigPath(config, runtime.cwd, target);
      const data = await validateRelease(releasePath, config?.config.release?.publicKeys);
      writeSuccess(runtime, parsed.json, command, data, humanRelease(data));
      return EXIT_CODES.success;
    }
    if (isUnsupportedCommand(args)) {
      throw new CliError("UNSUPPORTED_COMMAND", `The command "${args.slice(0, 2).join(" ")}" is not available yet because its Admin API workflow is not ready.`, EXIT_CODES.usage);
    }
    throw new CliError("USAGE", `Unknown command or invalid arguments: ${args.join(" ")}`, EXIT_CODES.usage);
  } catch (error) {
    const cliError = asCliError(error);
    writeFailure(runtime, parsed?.json ?? argv.includes("--json"), command, cliError);
    return cliError.exitCode;
  }
}

export function createDefaultRuntime(): CliRuntime {
  return {
    cwd: process.cwd(), env: process.env, nodeVersion: process.version, bunVersion: process.versions.bun,
    fetch: globalThis.fetch, stdout: (value) => process.stdout.write(value), stderr: (value) => process.stderr.write(value),
  };
}
