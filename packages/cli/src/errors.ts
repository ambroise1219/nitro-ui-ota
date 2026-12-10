export const EXIT_CODES = {
  success: 0,
  usage: 2,
  config: 3,
  requirement: 4,
  authentication: 5,
  api: 6,
  timeout: 7,
  network: 8,
  validation: 9,
} as const;

export class CliError extends Error {
  readonly exitCode: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(code: string, message: string, exitCode: number, details?: Record<string, unknown>) {
    super(message);
    this.name = "CliError";
    this.code = code;
    this.exitCode = exitCode;
    this.details = details;
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const SENSITIVE_KEY = /(token|secret|password|private.?key|credential|authorization|api.?key)/i;

export function redactValue(value: unknown, token?: string): unknown {
  if (typeof value === "string") return token ? value.split(token).join("[REDACTED]") : value;
  if (Array.isArray(value)) return value.map((item) => redactValue(item, token));
  if (isRecord(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      const safeKey = token && key.includes(token) ? "[REDACTED]" : key;
      return [safeKey, SENSITIVE_KEY.test(key) ? "[REDACTED]" : redactValue(item, token)];
    }));
  }
  return value;
}

export function redactText(value: string, token?: string): string {
  const clean = token ? value.split(token).join("[REDACTED]") : value;
  return clean.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 500);
}

export function asCliError(error: unknown): CliError {
  if (error instanceof CliError) return error;
  return new CliError("INTERNAL_ERROR", "An unexpected error occurred.", EXIT_CODES.network);
}
