import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { adminScopePreHandler, type AdminContext } from "./auth.js";

// Read-only admin views of what installations did with a channel's deployments: who received and ran an update,
// who did not, what failed, and one device's event timeline. Everything is derived from installations,
// delivery_receipts and update_events inside the tenant transaction (forced RLS); nothing here writes.

const prefix = "/api/v1/admin/applications/:applicationId";
const uuid = { type: "string", format: "uuid" } as const;
const deploymentId = { type: "string", pattern: "^dep_[A-Za-z0-9_-]{8,80}$" } as const;
const installationId = { type: "string", minLength: 16, maxLength: 128 } as const;
const limit = { type: "integer", minimum: 1, maximum: 100, default: 50 } as const;
const cursor = { type: "string", minLength: 1, maxLength: 512 } as const;
export const installationStates = ["not_offered", "offered", "downloading", "downloaded", "pending", "rejected", "failed", "rolled_back", "confirmed"] as const;
type InstallationState = typeof installationStates[number];
const failureTypes = ["signature_failed", "hash_failed", "compatibility_failed", "startup_failed", "rollback", "update_rejected"];

const object = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties });
const routeSchema = (summary: string, path: Record<string, unknown>, query: Record<string, unknown>) => ({
  tags: ["admin"], summary, security: [{ bearerAuth: [] }], params: object({ applicationId: uuid, ...path }), querystring: object(query, []),
});

class ApiError extends Error { constructor(readonly statusCode: number, readonly code: string, message: string) { super(message); } }
const fail = (status: number, code: string, message: string): never => { throw new ApiError(status, code, message); };
const required = <T>(value: T | undefined, code: string): T => value ?? fail(404, code, "Resource is unknown.");

// Opaque keyset cursors: base64url JSON of the last row's sort key. A malformed cursor is a 400, never a silent restart.
function encodeCursor(value: [string, string]): string { return Buffer.from(JSON.stringify(value)).toString("base64url"); }
function decodeCursor(value: string | undefined): [string, string] | null {
  if (value === undefined) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
    if (Array.isArray(parsed) && parsed.length === 2 && typeof parsed[0] === "string" && typeof parsed[1] === "string" && Number.isFinite(Date.parse(parsed[0]))) {
      return [parsed[0], parsed[1]];
    }
  } catch { /* falls through */ }
  return fail(400, "INVALID_CURSOR", "The cursor is invalid.");
}

async function scopedApp(context: AdminContext, id: string): Promise<string> {
  const row = (await context.client.query<{ id: string }>(
    "SELECT id FROM applications WHERE organization_id=$1 AND id=$2 AND status='active' AND ($3::uuid IS NULL OR project_id=$3)",
    [context.organizationId, id, context.projectId])).rows[0];
  return required(row, "APPLICATION_UNKNOWN").id;
}
async function scopedChannel(context: AdminContext, applicationId: string, id: string): Promise<string> {
  const row = (await context.client.query<{ id: string }>(
    "SELECT id FROM channels WHERE organization_id=$1 AND application_id=$2 AND id=$3", [context.organizationId, applicationId, id])).rows[0];
  return required(row, "CHANNEL_UNKNOWN").id;
}
interface TargetDeployment { id: string; deployment_id: string; release_id: string }
/** The deployment asked for, or the channel's current one (highest active/paused sequence). */
async function targetDeployment(context: AdminContext, channelId: string, requested?: string): Promise<TargetDeployment> {
  const row = (await context.client.query<TargetDeployment>(
    `SELECT d.id, d.deployment_id, r.release_id FROM deployments d JOIN releases r ON r.organization_id=d.organization_id AND r.id=d.release_id
     WHERE d.organization_id=$1 AND d.channel_id=$2 AND ($3::text IS NULL AND d.status IN ('active','paused') OR d.deployment_id=$3)
     ORDER BY d.sequence DESC LIMIT 1`, [context.organizationId, channelId, requested ?? null])).rows[0];
  return required(row, "DEPLOYMENT_UNKNOWN");
}

// The most advanced state reached for the target deployment, whatever order the batched events arrived in.
const stateRank = `CASE e.event_type
  WHEN 'startup_confirmed' THEN 1 WHEN 'rollback' THEN 2
  WHEN 'signature_failed' THEN 3 WHEN 'hash_failed' THEN 3 WHEN 'compatibility_failed' THEN 3 WHEN 'startup_failed' THEN 3
  WHEN 'update_rejected' THEN 4 WHEN 'activation_pending' THEN 5 WHEN 'download_completed' THEN 6 WHEN 'download_started' THEN 7
  ELSE 8 END`;
const stateOf = `CASE x.rank WHEN 1 THEN 'confirmed' WHEN 2 THEN 'rolled_back' WHEN 3 THEN 'failed' WHEN 4 THEN 'rejected'
  WHEN 5 THEN 'pending' WHEN 6 THEN 'downloaded' WHEN 7 THEN 'downloading' WHEN 8 THEN 'offered'
  ELSE CASE WHEN x.offered_at IS NULL THEN 'not_offered' ELSE 'offered' END END`;

interface InstallationRow {
  installation_id: string; platform: string; last_seen_at: Date; offered_at: Date | null; state: InstallationState;
  last_type: string | null; last_error: string | null; last_at: Date | null;
}
interface EventRow {
  id: string; event_id: string; event_type: string; error_code: string | null; deployment_id: string | null; release_id: string | null;
  runtime_fingerprint: string; occurred_at: Date; detail: string | null;
}

type Handler = (request: FastifyRequest, context: AdminContext, applicationId: string) => Promise<unknown>;
function handler(fn: Handler) {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const context = request.adminContext!;
    try { return await fn(request, context, await scopedApp(context, (request.params as { applicationId: string }).applicationId)); }
    catch (error) {
      if (error instanceof ApiError) return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
      throw error;
    }
  };
}

export function registerAdminInstallations(app: FastifyInstance, deps: { pool: Pool }): void {
  const read = adminScopePreHandler(deps.pool, ["ota.read"]);

  app.get(`${prefix}/channels/:channelId/installations`, {
    preHandler: read,
    schema: routeSchema("List the installations of a channel with their state for one deployment", { channelId: uuid },
      { deploymentId, state: { type: "string", enum: [...installationStates] }, limit, cursor }),
  }, handler(async (request, context, applicationId) => {
    const query = request.query as { deploymentId?: string; state?: InstallationState; limit: number; cursor?: string };
    const channelId = await scopedChannel(context, applicationId, (request.params as { channelId: string }).channelId);
    const target = await targetDeployment(context, channelId, query.deploymentId);
    const after = decodeCursor(query.cursor);
    // Members of the channel: installations that received at least one of its deployments (events require a receipt).
    const rows = (await context.client.query<InstallationRow>(
      `WITH members AS (
         SELECT DISTINCT dr.installation_id FROM delivery_receipts dr
         JOIN deployments d ON d.organization_id=dr.organization_id AND d.id=dr.deployment_id
         WHERE dr.organization_id=$1 AND dr.application_id=$2 AND d.channel_id=$3
       ), x AS (
         SELECT i.installation_id, i.platform, i.last_seen_at,
           (SELECT dr.delivered_at FROM delivery_receipts dr WHERE dr.organization_id=$1 AND dr.application_id=$2
              AND dr.deployment_id=$4 AND dr.installation_id=i.installation_id) AS offered_at,
           (SELECT MIN(${stateRank}) FROM update_events e WHERE e.organization_id=$1 AND e.deployment_id=$4
              AND e.installation_id=i.installation_id) AS rank
         FROM installations i JOIN members m ON m.installation_id=i.installation_id
         WHERE i.organization_id=$1 AND i.application_id=$2
       ), s AS (SELECT x.*, ${stateOf} AS state FROM x)
       SELECT s.installation_id, s.platform, s.last_seen_at, s.offered_at, s.state,
         l.event_type AS last_type, l.error_code AS last_error, l.occurred_at AS last_at
       FROM s LEFT JOIN LATERAL (
         SELECT e.event_type, e.error_code, e.occurred_at FROM update_events e
         WHERE e.organization_id=$1 AND e.application_id=$2 AND e.installation_id=s.installation_id
         ORDER BY e.occurred_at DESC, e.created_at DESC LIMIT 1) l ON true
       WHERE ($5::text IS NULL OR s.state=$5)
         AND ($6::timestamptz IS NULL OR (s.last_seen_at, s.installation_id) < ($6::timestamptz, $7::text))
       ORDER BY s.last_seen_at DESC, s.installation_id DESC LIMIT $8`,
      [context.organizationId, applicationId, channelId, target.id, query.state ?? null, after?.[0] ?? null, after?.[1] ?? null, query.limit + 1])).rows;
    const page = rows.slice(0, query.limit);
    const last = page.at(-1);
    return {
      deploymentId: target.deployment_id,
      data: page.map((row) => ({
        installationId: row.installation_id, platform: row.platform, lastSeenAt: row.last_seen_at.toISOString(),
        offeredAt: row.offered_at?.toISOString() ?? null, releaseId: row.offered_at ? target.release_id : null, state: row.state,
        lastEvent: row.last_type ? { type: row.last_type, errorCode: row.last_error, occurredAt: row.last_at!.toISOString() } : null,
      })),
      nextCursor: rows.length > query.limit && last ? encodeCursor([last.last_seen_at.toISOString(), last.installation_id]) : null,
    };
  }));

  app.get(`${prefix}/installations/:installationId/events`, {
    preHandler: read,
    schema: routeSchema("List one installation's events, newest first", { installationId }, { limit, cursor }),
  }, handler(async (request, context, applicationId) => {
    const query = request.query as { limit: number; cursor?: string };
    const installation = (request.params as { installationId: string }).installationId;
    required((await context.client.query("SELECT 1 FROM installations WHERE organization_id=$1 AND application_id=$2 AND installation_id=$3",
      [context.organizationId, applicationId, installation])).rows[0], "INSTALLATION_UNKNOWN");
    const after = decodeCursor(query.cursor);
    const rows = (await context.client.query<EventRow>(
      `SELECT e.id, e.event_id, e.event_type, e.error_code, d.deployment_id, r.release_id, e.runtime_fingerprint, e.occurred_at,
         e.metadata->>'detail' AS detail
       FROM update_events e
       LEFT JOIN deployments d ON d.organization_id=e.organization_id AND d.id=e.deployment_id
       LEFT JOIN releases r ON r.organization_id=e.organization_id AND r.id=e.release_id
       WHERE e.organization_id=$1 AND e.application_id=$2 AND e.installation_id=$3
         AND ($4::timestamptz IS NULL OR (e.occurred_at, e.id) < ($4::timestamptz, $5::uuid))
       ORDER BY e.occurred_at DESC, e.id DESC LIMIT $6`,
      [context.organizationId, applicationId, installation, after?.[0] ?? null, after?.[1] ?? null, query.limit + 1])).rows;
    const page = rows.slice(0, query.limit);
    const last = page.at(-1);
    return {
      data: page.map((row) => ({
        eventId: row.event_id, type: row.event_type, errorCode: row.error_code, deploymentId: row.deployment_id, releaseId: row.release_id,
        runtimeFingerprint: row.runtime_fingerprint, occurredAt: row.occurred_at.toISOString(), detail: row.detail,
      })),
      nextCursor: rows.length > query.limit && last ? encodeCursor([last.occurred_at.toISOString(), last.id]) : null,
    };
  }));

  app.get(`${prefix}/channels/:channelId/errors`, {
    preHandler: read,
    schema: routeSchema("Count installations per failure type and error code for one deployment", { channelId: uuid }, { deploymentId }),
  }, handler(async (request, context, applicationId) => {
    const query = request.query as { deploymentId?: string };
    const channelId = await scopedChannel(context, applicationId, (request.params as { channelId: string }).channelId);
    const target = await targetDeployment(context, channelId, query.deploymentId);
    const rows = (await context.client.query<{ event_type: string; error_code: string | null; installations: string }>(
      `SELECT e.event_type, e.error_code, COUNT(DISTINCT e.installation_id)::text AS installations FROM update_events e
       WHERE e.organization_id=$1 AND e.deployment_id=$2 AND (e.event_type = ANY($3::text[]) OR e.error_code IS NOT NULL)
       GROUP BY e.event_type, e.error_code ORDER BY COUNT(DISTINCT e.installation_id) DESC, e.event_type, e.error_code NULLS FIRST`,
      [context.organizationId, target.id, failureTypes])).rows;
    return {
      deploymentId: target.deployment_id,
      counts: rows.map((row) => ({ type: row.event_type, errorCode: row.error_code, installations: Number(row.installations) })),
    };
  }));
}
