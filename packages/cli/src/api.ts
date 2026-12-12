import { readFile } from "node:fs/promises";
import { CliError, EXIT_CODES, isRecord, redactValue } from "./errors.js";
import { parseJsonUniqueKeys } from "./json.js";

export interface ApiRuntime {
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
}

export interface ApplicationList {
  applications: unknown[];
  nextCursor: string | null;
}

export interface ProjectList {
  projects: unknown[];
  nextCursor: string | null;
}

export interface CreateProjectInput {
  name: string;
  slug: string;
}

export interface CreateApplicationInput {
  projectId: string;
  name: string;
  slug: string;
  platforms: Array<{
    platform: "ios" | "android";
    applicationIdentifier: string;
    attestationConfig: {
      teamId?: string;
      appAttestEnvironment?: "development" | "production";
      signingCertificateSha256?: string;
      attestationMode?: "required" | "optional";
    };
  }>;
}

export function validateApiBaseUrl(value: string): URL {
  let url: URL;
  try { url = new URL(value); }
  catch { throw new CliError("CONFIG_INVALID", "OTA_API_URL must be a valid absolute URL.", EXIT_CODES.config); }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new CliError("CONFIG_INVALID", "OTA_API_URL must use HTTPS (HTTP is allowed for localhost only).", EXIT_CODES.config);
  const local = url.hostname === "localhost" || url.hostname === "::1" || url.hostname === "[::1]" || /^127(?:\.\d{1,3}){3}$/.test(url.hostname);
  if (url.protocol === "http:" && !local) throw new CliError("CONFIG_INVALID", "OTA_API_URL must use HTTPS outside localhost.", EXIT_CODES.config);
  if (url.username || url.password || url.search || url.hash) throw new CliError("CONFIG_INVALID", "OTA_API_URL must not contain credentials, a query string or a fragment.", EXIT_CODES.config);
  return url;
}

function invalidApplicationInput(message: string): never {
  throw new CliError("CONFIG_INVALID", message, EXIT_CODES.config);
}

function assertAllowedKeys(value: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) invalidApplicationInput(`${label} contains an unsupported field: ${key}.`);
  }
}

function requiredString(value: unknown, label: string, maxLength: number): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > maxLength) {
    invalidApplicationInput(`${label} must be a non-empty string of at most ${maxLength} characters.`);
  }
  return value;
}

export function validateCreateProjectInput(name: string, slug: string): CreateProjectInput {
  requiredString(name, "Project name", 120);
  requiredString(slug, "Project slug", 64);
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) invalidApplicationInput("Project slug must contain lowercase letters, numbers and single hyphens.");
  return { name, slug };
}

export function validateCreateApplicationInput(value: unknown): CreateApplicationInput {
  if (!isRecord(value)) invalidApplicationInput("Application specification must be a JSON object.");
  assertAllowedKeys(value, ["projectId", "name", "slug", "platforms"], "Application specification");
  const projectId = requiredString(value.projectId, "projectId", 36);
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(projectId)) {
    invalidApplicationInput("projectId must be a UUID.");
  }
  const name = requiredString(value.name, "name", 120);
  const slug = requiredString(value.slug, "slug", 64);
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) invalidApplicationInput("slug must contain lowercase letters, numbers and single hyphens.");
  if (!Array.isArray(value.platforms) || value.platforms.length === 0) invalidApplicationInput("platforms must contain at least one platform.");

  const seenPlatforms = new Set<string>();
  const platforms: CreateApplicationInput["platforms"] = [];
  for (let index = 0; index < value.platforms.length; index += 1) {
    const platform = value.platforms[index];
    if (!isRecord(platform)) invalidApplicationInput(`platforms[${index}] must be an object.`);
    assertAllowedKeys(platform, ["platform", "applicationIdentifier", "attestationConfig"], `platforms[${index}]`);
    if (platform.platform !== "ios" && platform.platform !== "android") invalidApplicationInput(`platforms[${index}].platform must be ios or android.`);
    if (seenPlatforms.has(platform.platform)) invalidApplicationInput(`Platform ${platform.platform} is configured more than once.`);
    seenPlatforms.add(platform.platform);
    const applicationIdentifier = requiredString(platform.applicationIdentifier, `platforms[${index}].applicationIdentifier`, 255);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]$/.test(applicationIdentifier)) {
      invalidApplicationInput(`platforms[${index}].applicationIdentifier has an invalid bundle/package identifier format.`);
    }
    if (!isRecord(platform.attestationConfig)) invalidApplicationInput(`platforms[${index}].attestationConfig must be an object.`);
    assertAllowedKeys(platform.attestationConfig, ["teamId", "appAttestEnvironment", "signingCertificateSha256", "attestationMode"], `platforms[${index}].attestationConfig`);
    const config = platform.attestationConfig;
    if (config.attestationMode !== undefined && config.attestationMode !== "required" && config.attestationMode !== "optional") {
      invalidApplicationInput(`platforms[${index}].attestationConfig.attestationMode must be required or optional.`);
    }
    // Omitted means required on the server; sent only when given so the stored config stays as written.
    const mode = config.attestationMode === undefined ? {} : { attestationMode: config.attestationMode as "required" | "optional" };
    if (platform.platform === "ios") {
      const teamId = requiredString(config.teamId, `platforms[${index}].attestationConfig.teamId`, 20);
      if (teamId.length < 10) invalidApplicationInput(`platforms[${index}].attestationConfig.teamId must contain at least 10 characters.`);
      if (config.appAttestEnvironment !== "development" && config.appAttestEnvironment !== "production") {
        invalidApplicationInput(`platforms[${index}].attestationConfig.appAttestEnvironment must be development or production.`);
      }
      if (config.signingCertificateSha256 !== undefined) invalidApplicationInput("iOS attestationConfig cannot contain signingCertificateSha256.");
      platforms.push({ platform: "ios", applicationIdentifier, attestationConfig: { teamId, appAttestEnvironment: config.appAttestEnvironment, ...mode } });
    } else {
      const signingCertificateSha256 = requiredString(config.signingCertificateSha256, `platforms[${index}].attestationConfig.signingCertificateSha256`, 64);
      if (!/^[a-f0-9]{64}$/.test(signingCertificateSha256)) invalidApplicationInput("Android signingCertificateSha256 must contain 64 lowercase hexadecimal characters.");
      if (config.teamId !== undefined || config.appAttestEnvironment !== undefined) invalidApplicationInput("Android attestationConfig cannot contain iOS Team ID or App Attest environment fields.");
      platforms.push({ platform: "android", applicationIdentifier, attestationConfig: { signingCertificateSha256, ...mode } });
    }
  }
  return { projectId, name, slug, platforms };
}

export async function readCreateApplicationInput(path: string): Promise<CreateApplicationInput> {
  let parsed: unknown;
  try {
    parsed = parseJsonUniqueKeys(await readFile(path, "utf8"));
  } catch (error) {
    const reason = error instanceof SyntaxError ? "invalid JSON" : "could not be read";
    throw new CliError("CONFIG_INVALID", `Application specification ${reason}: ${path}`, EXIT_CODES.config);
  }
  return validateCreateApplicationInput(parsed);
}

function extractCollection(value: unknown, collectionName: "applications" | "projects"): { items: unknown[]; nextCursor: string | null } {
  if (!isRecord(value)) throw new CliError("API_ERROR", `Admin API returned an unexpected ${collectionName} response.`, EXIT_CODES.api);
  const items = Array.isArray(value.data) ? value.data
    : Array.isArray(value.items) ? value.items
      : isRecord(value.data) && Array.isArray(value.data.items) ? value.data.items : undefined;
  if (!items) throw new CliError("API_ERROR", `Admin API response did not contain a ${collectionName} array.`, EXIT_CODES.api);
  const cursor = value.nextCursor ?? (isRecord(value.pagination) ? value.pagination.nextCursor : undefined);
  return { items, nextCursor: typeof cursor === "string" && cursor.length > 0 ? cursor : null };
}

function apiErrorMessage(body: unknown, token: string): string {
  if (isRecord(body)) {
    const error = body.error;
    const message = isRecord(error) && typeof error.message === "string" ? error.message
      : typeof body.message === "string" ? body.message
        : typeof body.detail === "string" ? body.detail : undefined;
    if (message) return String(redactValue(message, token)).slice(0, 300);
  }
  return "Admin API rejected the request.";
}

export async function adminRequest(
  runtime: ApiRuntime, method: "GET" | "POST" | "PUT" | "PATCH", path: string, body?: unknown,
  options: { binary?: Uint8Array<ArrayBuffer>; headers?: Record<string, string>; rawResponse?: boolean } = {},
): Promise<unknown> {
  const apiUrl = runtime.env.OTA_API_URL?.trim();
  const token = runtime.env.OTA_TOKEN?.trim();
  if (!apiUrl) throw new CliError("REQUIREMENT_MISSING", "OTA_API_URL is required for this Admin API command.", EXIT_CODES.requirement);
  if (!token) throw new CliError("AUTH_REQUIRED", "OTA_TOKEN is required for this Admin API command.", EXIT_CODES.authentication);

  const baseUrl = validateApiBaseUrl(apiUrl);
  const requestUrl = new URL(path.replace(/^\//, ""), baseUrl.href.endsWith("/") ? baseUrl : `${baseUrl.href}/`);
  const timeoutValue = runtime.env.OTA_TIMEOUT_MS;
  const timeoutMs = timeoutValue === undefined ? 10_000 : Number(timeoutValue);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
    throw new CliError("CONFIG_INVALID", "OTA_TIMEOUT_MS must be an integer between 100 and 120000.", EXIT_CODES.config);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await runtime.fetch(requestUrl, {
      method,
      headers: {
        accept: "application/json",
        authorization: `Bearer ${token}`,
        ...(options.binary ? { "content-type": "application/octet-stream" } : body === undefined ? {} : { "content-type": "application/json" }),
        ...options.headers,
      },
      ...(options.binary ? { body: options.binary } : body === undefined ? {} : { body: JSON.stringify(body) }),
      redirect: "error",
      signal: controller.signal,
    });
    const text = await response.text();
    let responseBody: unknown = null;
    try { if (text.length > 0) responseBody = JSON.parse(text) as unknown; }
    catch {
      if (response.ok) throw new CliError("API_ERROR", "Admin API returned invalid JSON.", EXIT_CODES.api);
    }
    if (!response.ok) {
      const message = apiErrorMessage(responseBody, token);
      if (response.status === 401 || response.status === 403) {
        throw new CliError("AUTH_REQUIRED", message, EXIT_CODES.authentication, { status: response.status });
      }
      throw new CliError("API_ERROR", message, EXIT_CODES.api, { status: response.status });
    }
    return options.rawResponse ? responseBody : redactValue(responseBody, token);
  } catch (error) {
    if (error instanceof CliError) throw error;
    if (controller.signal.aborted) throw new CliError("NETWORK_TIMEOUT", `Admin API request timed out after ${timeoutMs} ms.`, EXIT_CODES.timeout);
    throw new CliError("NETWORK_ERROR", "Could not reach the Admin API. Check the URL and network connection.", EXIT_CODES.network);
  } finally {
    clearTimeout(timeout);
  }
}

export async function listApplications(runtime: ApiRuntime): Promise<ApplicationList> {
  const result = extractCollection(await adminRequest(runtime, "GET", "api/v1/admin/applications?limit=100"), "applications");
  return { applications: result.items, nextCursor: result.nextCursor };
}

export async function listProjects(runtime: ApiRuntime): Promise<ProjectList> {
  const result = extractCollection(await adminRequest(runtime, "GET", "api/v1/admin/projects?limit=100"), "projects");
  return { projects: result.items, nextCursor: result.nextCursor };
}

export async function createProject(runtime: ApiRuntime, input: CreateProjectInput): Promise<Record<string, unknown>> {
  const result = await adminRequest(runtime, "POST", "api/v1/admin/projects", input);
  if (!isRecord(result)) throw new CliError("API_ERROR", "Admin API returned an unexpected project response.", EXIT_CODES.api);
  return result;
}

export async function createApplication(runtime: ApiRuntime, input: CreateApplicationInput): Promise<Record<string, unknown>> {
  const result = await adminRequest(runtime, "POST", "api/v1/admin/applications", input);
  if (!isRecord(result)) throw new CliError("API_ERROR", "Admin API returned an unexpected application response.", EXIT_CODES.api);
  return result;
}
