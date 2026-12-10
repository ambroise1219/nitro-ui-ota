import type { Pool } from "pg";
import { describe, expect, it } from "bun:test";
import { databaseReadiness } from "../src/db.js";

function readinessPool(row: {
  role_name: string;
  migrations_present: boolean;
  is_superuser: boolean;
  bypasses_rls: boolean;
}): Pool {
  return { query: async () => ({ rows: [row] }) } as unknown as Pool;
}

describe("database readiness role isolation", () => {
  it("accepts the dedicated admin and client roles independently", async () => {
    const base = { migrations_present: true, is_superuser: false, bypasses_rls: false };
    await expect(databaseReadiness(readinessPool({ ...base, role_name: "ota_admin" }), "ota_admin")).resolves.toEqual({ ready: true });
    await expect(databaseReadiness(readinessPool({ ...base, role_name: "ota_client" }), "ota_client")).resolves.toEqual({ ready: true });
  });

  it("rejects the wrong role, superusers, and BYPASSRLS for either pool", async () => {
    const base = { migrations_present: true, is_superuser: false, bypasses_rls: false };
    await expect(databaseReadiness(readinessPool({ ...base, role_name: "ota_client" }), "ota_admin")).resolves.toEqual({ ready: false, reason: "unsafe_database_role" });
    await expect(databaseReadiness(readinessPool({ ...base, role_name: "ota_admin", is_superuser: true }), "ota_admin")).resolves.toEqual({ ready: false, reason: "unsafe_database_role" });
    await expect(databaseReadiness(readinessPool({ ...base, role_name: "ota_client", bypasses_rls: true }), "ota_client")).resolves.toEqual({ ready: false, reason: "unsafe_database_role" });
  });
});
