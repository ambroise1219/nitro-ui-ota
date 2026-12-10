import { createHash, randomBytes } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool, PoolClient } from "pg";
import type { AdminScope } from "@ota/protocol";

export interface AdminContext {
  client: PoolClient;
  organizationId: string;
  tokenId: string;
  projectId: string | null;
  scopes: string[];
}

declare module "fastify" {
  interface FastifyRequest {
    adminContext?: AdminContext;
  }
}

const TOKEN_PATTERN = /^ota1\.([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/i;

export function hashAdminBearer(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

export function createAdminBearer(organizationId: string): string {
  return `ota1.${organizationId}.${randomBytes(32).toString("base64url")}`;
}

export function parseAdminBearer(header: string | undefined): {
  organizationId: string;
  tokenHash: Buffer;
} | null {
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return null;
  const token = match[1];
  const tokenMatch = TOKEN_PATTERN.exec(token);
  if (!tokenMatch) return null;
  return { organizationId: tokenMatch[1].toLowerCase(), tokenHash: hashAdminBearer(token) };
}

function sendAuthError(reply: FastifyReply, statusCode: number, code: string, message: string) {
  return reply.code(statusCode).send({ error: { code, message } });
}

export function adminScopePreHandler(pool: Pool, requiredScopes: readonly AdminScope[]) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = parseAdminBearer(request.headers.authorization);
    if (!parsed) {
      return sendAuthError(reply, 401, "UNAUTHENTICATED", "A valid admin bearer token is required.");
    }

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.organization_id', $1, true)", [parsed.organizationId]);
      await client.query("SELECT set_config('row_security', 'on', true)");

      const tokenResult = await client.query<{
        id: string;
        organization_id: string;
        project_id: string | null;
        scopes: string[];
      }>(
        `SELECT id, organization_id, project_id, scopes
         FROM api_tokens
         WHERE organization_id = $1
           AND token_hash = $2
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > now())`,
        [parsed.organizationId, parsed.tokenHash],
      );
      const token = tokenResult.rows[0];
      if (!token) {
        await client.query("ROLLBACK");
        client.release();
        return sendAuthError(reply, 401, "UNAUTHENTICATED", "The admin bearer token is invalid or expired.");
      }

      const missingScopes = requiredScopes.filter((scope) => !token.scopes.includes(scope));
      if (missingScopes.length > 0) {
        await client.query("ROLLBACK");
        client.release();
        return sendAuthError(reply, 403, "INSUFFICIENT_SCOPE", "The token does not grant the required permission.");
      }

      await client.query(
        "UPDATE api_tokens SET last_used_at = now() WHERE organization_id = $1 AND id = $2",
        [parsed.organizationId, token.id],
      );
      request.adminContext = {
        client,
        organizationId: token.organization_id,
        tokenId: token.id,
        projectId: token.project_id,
        scopes: token.scopes,
      };
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      client.release();
      throw error;
    }
  };
}

export function registerAdminTransactionLifecycle(app: FastifyInstance): void {
  app.addHook("onResponse", async (request, reply) => {
    const context = request.adminContext;
    if (!context) return;
    request.adminContext = undefined;
    try {
      if (reply.statusCode >= 400) await context.client.query("ROLLBACK");
      else await context.client.query("COMMIT");
    } catch (error) {
      request.log.error({ err: error }, "Failed to finish admin database transaction");
    } finally {
      context.client.release();
    }
  });
}
