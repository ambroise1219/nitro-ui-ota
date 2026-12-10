import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Pool } from "pg";

export async function applyMigrations(pool: Pool, migrationsDirectory: string): Promise<string[]> {
  const files = (await readdir(migrationsDirectory))
    .filter((file) => /^\d+_[a-z0-9_-]+\.sql$/.test(file))
    .sort();
  const client = await pool.connect();
  const applied: string[] = [];

  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL search_path TO ota, public");
    await client.query("SELECT pg_advisory_xact_lock(hashtext('ota.control_plane.migrations'))");
    await client.query(`
      CREATE TABLE IF NOT EXISTS ota.ota_schema_migrations (
        version text PRIMARY KEY,
        checksum char(64) NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT now()
      )
    `);
    await client.query("REVOKE ALL ON TABLE ota.ota_schema_migrations FROM PUBLIC, ota_admin, ota_client, ota_attestation, ota_token_admin");

    for (const file of files) {
      const sql = await readFile(join(migrationsDirectory, file), "utf8");
      const checksum = createHash("sha256").update(sql).digest("hex");
      const existing = await client.query<{ checksum: string }>(
        "SELECT checksum FROM ota.ota_schema_migrations WHERE version = $1",
        [file],
      );
      if (existing.rows[0]) {
        if (existing.rows[0].checksum.trim() !== checksum) {
          throw new Error(`Applied migration ${file} has changed; create a new migration instead.`);
        }
        continue;
      }

      await client.query(sql);
      await client.query(
        "INSERT INTO ota.ota_schema_migrations (version, checksum) VALUES ($1, $2)",
        [file, checksum],
      );
      applied.push(file);
    }

    await client.query("REVOKE ALL ON TABLE ota.ota_schema_migrations FROM PUBLIC, ota_admin, ota_client, ota_attestation, ota_token_admin");
    await client.query("COMMIT");
    return applied;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}
