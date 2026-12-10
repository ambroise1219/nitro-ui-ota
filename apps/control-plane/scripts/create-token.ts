import { randomUUID } from "node:crypto";
import { AdminScopeSchema } from "@ota/protocol";
import { Pool } from "pg";
import { createAdminBearer, hashAdminBearer } from "../src/auth.js";
import { withTenantTransaction } from "../src/db.js";

const databaseUrl = process.env.TOKEN_ADMIN_DATABASE_URL;
const organizationId = process.env.OTA_TOKEN_ORGANIZATION_ID;
const tokenName = process.env.OTA_TOKEN_NAME;
const rawScopes = process.env.OTA_TOKEN_SCOPES;
if (!databaseUrl || !organizationId || !tokenName || !rawScopes) {
  throw new Error("Set TOKEN_ADMIN_DATABASE_URL, OTA_TOKEN_ORGANIZATION_ID, OTA_TOKEN_NAME and OTA_TOKEN_SCOPES.");
}

const scopes = [...new Set(rawScopes.split(",").map((scope) => scope.trim()).filter(Boolean))];
if (scopes.length === 0 || scopes.some((scope) => !AdminScopeSchema.safeParse(scope).success)) {
  throw new Error(`OTA_TOKEN_SCOPES must contain only: ${AdminScopeSchema.options.join(", ")}`);
}

const projectId = process.env.OTA_TOKEN_PROJECT_ID || null;
const expiresAt = process.env.OTA_TOKEN_EXPIRES_AT || null;
if (expiresAt && Number.isNaN(Date.parse(expiresAt))) throw new Error("OTA_TOKEN_EXPIRES_AT must be a valid timestamp.");

const pool = new Pool({
  connectionString: databaseUrl,
  options: "-c search_path=ota,public",
  max: 1,
  application_name: "ota-control-plane-token-provisioning",
});

try {
  const bearer = createAdminBearer(organizationId);
  const tokenId = randomUUID();
  await withTenantTransaction(pool, organizationId, async (client) => {
    const organization = await client.query("SELECT id FROM organizations WHERE id = $1", [organizationId]);
    if (organization.rowCount === 0) throw new Error("Organization does not exist.");
    if (projectId) {
      const project = await client.query(
        "SELECT id FROM projects WHERE organization_id = $1 AND id = $2",
        [organizationId, projectId],
      );
      if (project.rowCount === 0) throw new Error("Project does not belong to the requested organization.");
    }

    await client.query(
      `INSERT INTO api_tokens (id, organization_id, project_id, token_hash, name, scopes, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [tokenId, organizationId, projectId, hashAdminBearer(bearer), tokenName, scopes, expiresAt],
    );
    await client.query(
      `INSERT INTO audit_events
        (id, organization_id, actor_type, action, resource_type, resource_id, metadata)
       VALUES ($1, $2, 'bootstrap', 'api_token.created', 'api_token', $3, $4::jsonb)`,
      [randomUUID(), organizationId, tokenId, JSON.stringify({ name: tokenName, scopes, projectId, expiresAt })],
    );
  });

  process.stdout.write(`Created token ${tokenId}. Copy this value now; it will not be stored again:\n${bearer}\n`);
} finally {
  await pool.end();
}
