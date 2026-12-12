# Single-host production deployment

`infra/production/compose.yaml` runs PostgreSQL on an internal network, applies migrations once, then starts the Control Plane on `127.0.0.1:${OTA_HTTP_PORT}` (default 18080). A TLS reverse proxy publishes it. Artifacts use the filesystem store in the `ota-artifacts` volume.

## First start

1. Copy `infra/production/.env.example` to `infra/production/.env`, `chmod 600`, fill every password with `openssl rand -hex 24` and set `OTA_IMAGE_TAG` to the deployed commit.
2. `docker compose -f infra/production/compose.yaml up -d --build`. Check `/healthz`, `/readyz` and `/openapi.json` on the loopback port.
3. Create the organization as the migrator. Row-level security applies, so set the tenant first:

   ```sh
   ORG=$(cat /proc/sys/kernel/random/uuid)
   printf "BEGIN;\nSELECT set_config('app.organization_id', '%s', true);\nINSERT INTO ota.organizations(id,name,slug) VALUES ('%s','Name','slug');\nCOMMIT;\n" "$ORG" "$ORG" \
     | docker compose -f infra/production/compose.yaml exec -T postgres psql -v ON_ERROR_STOP=1 -U ota_migrator -d ota -q
   ```

4. Create a scoped admin token; the value is printed once, on the line after "Copy this value now":

   ```sh
   OTA_TOKEN_ORGANIZATION_ID=$ORG OTA_TOKEN_NAME=console OTA_TOKEN_SCOPES=ota.read,ota.apps.manage \
     docker compose -f infra/production/compose.yaml --profile provisioning run --rm -T token
   ```

## Enabling delivery

Delivery stays off (fail-closed) until `infra/production/delivery.env` exists. The operator creates the keys on the host, in the directory mounted read-only at `/run/ota-secrets` (`OTA_SECRETS_DIR`, default `/srv/ota/secrets`), owned by uid 1000 with mode 600:

```sh
openssl genpkey -algorithm ed25519 -out release-signing.pem
openssl rand 32 | basenc --base64url | tr -d '=\n' > download-hmac.key
chown 1000:1000 release-signing.pem download-hmac.key && chmod 600 release-signing.pem download-hmac.key
```

Then copy `delivery.env.example` to `delivery.env` with the real HTTPS origin and restart the Control Plane. Back up the `ota-postgres-data` and `ota-artifacts` volumes and the secrets directory together.
