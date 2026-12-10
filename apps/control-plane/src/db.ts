import type { Pool, PoolClient } from "pg";

export async function withTenantTransaction<T>(
  pool: Pool,
  organizationId: string,
  operation: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.organization_id', $1, true)", [organizationId]);
    await client.query("SELECT set_config('row_security', 'on', true)");
    const result = await operation(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

export async function databaseReadiness(pool: Pool, expectedRole: "ota_admin" | "ota_client" | "ota_attestation"): Promise<{
  ready: boolean;
  reason?: "database_unavailable" | "migrations_missing" | "unsafe_database_role";
}> {
  try {
    const result = await pool.query<{
      role_name: string;
      migrations_present: boolean;
      is_superuser: boolean;
      bypasses_rls: boolean;
    }>(`
      SELECT
        current_user AS role_name,
        to_regclass('ota.ota_schema_migrations') IS NOT NULL AS migrations_present,
        role.rolsuper AS is_superuser,
        role.rolbypassrls AS bypasses_rls
      FROM pg_roles AS role
      WHERE role.rolname = current_user
    `);
    const row = result.rows[0];
    if (!row?.migrations_present) return { ready: false, reason: "migrations_missing" };
    if (row.role_name !== expectedRole || row.is_superuser || row.bypasses_rls) {
      return { ready: false, reason: "unsafe_database_role" };
    }
    return { ready: true };
  } catch {
    return { ready: false, reason: "database_unavailable" };
  }
}

export type { PoolClient };
