import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import { applyMigrations } from "../src/migrations.js";

const migratorUrl = process.env.MIGRATOR_DATABASE_URL;
if (!migratorUrl) throw new Error("MIGRATOR_DATABASE_URL is required; migrations must use ota_migrator.");

const pool = new Pool({
  connectionString: migratorUrl,
  options: "-c search_path=ota,public",
  max: 1,
  application_name: "ota-control-plane-migrations",
});

try {
  const directory = fileURLToPath(new URL("../migrations/", import.meta.url));
  const applied = await applyMigrations(pool, directory);
  process.stdout.write(applied.length > 0 ? `Applied: ${applied.join(", ")}\n` : "Database schema is up to date.\n");
} finally {
  await pool.end();
}
