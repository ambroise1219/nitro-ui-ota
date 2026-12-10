import { Pool } from "pg";
import { buildServer } from "./server.js";
import { createDeliveryDependencies } from "./delivery-config.js";
import { createNativeAttestationDependencies } from "./attestation-provider.js";

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error("DATABASE_URL is required.");
const clientDatabaseUrl = process.env.CLIENT_DATABASE_URL;
if (!clientDatabaseUrl) throw new Error("CLIENT_DATABASE_URL is required.");
const attestationDatabaseUrl = process.env.ATTESTATION_DATABASE_URL;
if (!attestationDatabaseUrl) throw new Error("ATTESTATION_DATABASE_URL is required.");

const adminPool = new Pool({
  connectionString: databaseUrl,
  options: "-c search_path=ota,public",
  max: 10,
  connectionTimeoutMillis: 5_000,
  idleTimeoutMillis: 30_000,
  application_name: "ota-control-plane-admin",
});
const clientPool = new Pool({
  connectionString: clientDatabaseUrl,
  options: "-c search_path=ota,public",
  max: 20,
  connectionTimeoutMillis: 5_000,
  idleTimeoutMillis: 30_000,
  application_name: "ota-control-plane-client",
});
const attestationPool = new Pool({
  connectionString: attestationDatabaseUrl,
  options: "-c search_path=ota,public",
  max: 5,
  connectionTimeoutMillis: 5_000,
  idleTimeoutMillis: 30_000,
  application_name: "ota-control-plane-attestation",
});

const app = await buildServer({ pool: adminPool, clientPool, attestationPool,
  ...createNativeAttestationDependencies({ pool: attestationPool, env: process.env }),
  ...await createDeliveryDependencies(process.env) });
const port = Number(process.env.PORT ?? 8080);
const host = process.env.HOST ?? "127.0.0.1";

if (!Number.isInteger(port) || port < 1 || port > 65_535) {
  throw new Error("PORT must be an integer between 1 and 65535.");
}

await app.listen({ host, port });
app.log.info({ host, port }, "OTA Control Plane listening");

const shutdown = async () => {
  await app.close();
  await Promise.all([adminPool.end(), clientPool.end(), attestationPool.end()]);
};

process.once("SIGINT", () => void shutdown().then(() => process.exit(0)));
process.once("SIGTERM", () => void shutdown().then(() => process.exit(0)));
