import { CliError, EXIT_CODES, isRecord, redactValue } from "./errors.js";

export interface ApiRuntime {
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
}

export interface ApplicationList {
  applications: unknown[];
  nextCursor: string | null;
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

function extractApplications(value: unknown): ApplicationList {
  if (Array.isArray(value)) return { applications: value, nextCursor: null };
  if (!isRecord(value)) throw new CliError("API_ERROR", "Admin API returned an unexpected applications response.", EXIT_CODES.api);
  if (Array.isArray(value.data)) {
    const cursor = value.nextCursor ?? (isRecord(value.pagination) ? value.pagination.nextCursor : undefined);
    return { applications: value.data, nextCursor: typeof cursor === "string" && cursor.length > 0 ? cursor : null };
  }
  const data = isRecord(value.data) ? value.data : value;
  const items = Array.isArray(data.items) ? data.items
    : Array.isArray(data.applications) ? data.applications
      : Array.isArray(value.items) ? value.items : undefined;
  if (!items) throw new CliError("API_ERROR", "Admin API response did not contain an applications array.", EXIT_CODES.api);
  const pagination = isRecord(data.pagination) ? data.pagination : isRecord(value.pagination) ? value.pagination : undefined;
  const cursor = data.nextCursor ?? value.nextCursor ?? pagination?.nextCursor;
  return { applications: items, nextCursor: typeof cursor === "string" && cursor.length > 0 ? cursor : null };
}

function apiErrorMessage(body: unknown, token: string): string {
  if (isRecord(body)) {
    const error = body.error;
    const message = typeof error === "string" ? error
      : isRecord(error) && typeof error.message === "string" ? error.message
        : typeof body.message === "string" ? body.message
          : typeof body.detail === "string" ? body.detail : undefined;
    if (message) return String(redactValue(message, token)).slice(0, 300);
  }
  return "Admin API rejected the request.";
}

export async function listApplications(runtime: ApiRuntime): Promise<ApplicationList> {
  const apiUrl = runtime.env.OTA_API_URL?.trim();
  const token = runtime.env.OTA_TOKEN?.trim();
  if (!apiUrl) throw new CliError("REQUIREMENT_MISSING", "OTA_API_URL is required for `ota apps list`.", EXIT_CODES.requirement);
  if (!token) throw new CliError("AUTH_REQUIRED", "OTA_TOKEN is required for `ota apps list`.", EXIT_CODES.authentication);

  const baseUrl = validateApiBaseUrl(apiUrl);
  const requestUrl = new URL("api/v1/admin/applications?limit=100", baseUrl.href.endsWith("/") ? baseUrl : `${baseUrl.href}/`);
  const timeoutValue = runtime.env.OTA_TIMEOUT_MS;
  const timeoutMs = timeoutValue === undefined ? 10_000 : Number(timeoutValue);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) throw new CliError("CONFIG_INVALID", "OTA_TIMEOUT_MS must be an integer between 100 and 120000.", EXIT_CODES.config);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await runtime.fetch(requestUrl, {
      method: "GET",
      headers: { accept: "application/json", authorization: `Bearer ${token}` },
      signal: controller.signal,
    });
    const text = await response.text();
    let body: unknown = null;
    try { if (text.length > 0) body = JSON.parse(text) as unknown; }
    catch {
      if (response.ok) throw new CliError("API_ERROR", "Admin API returned invalid JSON.", EXIT_CODES.api);
    }
    if (!response.ok) {
      const message = apiErrorMessage(body, token);
      if (response.status === 401 || response.status === 403) throw new CliError("AUTH_REQUIRED", message, EXIT_CODES.authentication, { status: response.status });
      throw new CliError("API_ERROR", message, EXIT_CODES.api, { status: response.status });
    }
    const result = extractApplications(body);
    const nextCursor = result.nextCursor ? String(redactValue(result.nextCursor, token)) : null;
    return { applications: result.applications.map((application) => redactValue(application, token)), nextCursor };
  } catch (error) {
    if (error instanceof CliError) throw error;
    if (controller.signal.aborted) throw new CliError("NETWORK_TIMEOUT", `Admin API request timed out after ${timeoutMs} ms.`, EXIT_CODES.timeout);
    throw new CliError("NETWORK_ERROR", "Could not reach the Admin API. Check the URL and network connection.", EXIT_CODES.network);
  } finally {
    clearTimeout(timeout);
  }
}
