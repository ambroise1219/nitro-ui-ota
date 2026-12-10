# Control Plane

The Control Plane provides tenant-scoped administration, signed runtime registration, release validation, rollout, rollback, attested update delivery and adoption events. See [release lifecycle](RELEASE-LIFECYCLE.md) and [operations](../../docs/operations/vertical-ota.md).

## Database roles

Use the dedicated `ota` schema and the roles provisioned by the deployment stack:

- `ota_bootstrap`: privileged provisioning role; keep its credentials out of the service.
- `ota_migrator`: owns schema `ota` and runs migrations through `MIGRATOR_DATABASE_URL`.
- `ota_admin`: admin API role used by `DATABASE_URL`; it can manage tenant projects, applications and runtime profiles, and advance release/deployment statuses through database-enforced transitions.
- `ota_client`: public update-check role used by `CLIENT_DATABASE_URL`; it can read release metadata and update installation/challenge counters, but cannot publish releases or create App Attest keys.
- `ota_attestation`: isolated enrollment role used by `ATTESTATION_DATABASE_URL`; it can read application platform identity and insert verified App Attest key records, opaque key-index rows and system audit events.
- `ota_token_admin`: narrowly scoped token provisioning role used only by `TOKEN_ADMIN_DATABASE_URL`. It can read organizations/projects and insert API tokens/audit events; it cannot read, update or revoke existing tokens and has no DDL privileges.

The migration grants each runtime role narrow table/column privileges and default privileges for future migrations. Immutable data has no update/delete grants; mutable status, installation and usage fields have column-level grants plus database transition triggers. Every tenant table has RLS enabled and forced. Each tenant transaction sets `app.organization_id` locally before querying tenant data. The public application index contains only public IDs and opaque internal routing IDs; the client update-check verifies provider attestation before looking up that index, then fetches application metadata inside the matching tenant transaction.

## Local setup

Install workspace dependencies from the repository root, then configure the runtime, migration and token-provisioning database URLs:

```sh
export DATABASE_URL='postgresql://ota_admin:...@127.0.0.1:5432/ota'
export CLIENT_DATABASE_URL='postgresql://ota_client:...@127.0.0.1:5432/ota'
export ATTESTATION_DATABASE_URL='postgresql://ota_attestation:...@127.0.0.1:5432/ota'
export MIGRATOR_DATABASE_URL='postgresql://ota_migrator:...@127.0.0.1:5432/ota'
export TOKEN_ADMIN_DATABASE_URL='postgresql://ota_token_admin:...@127.0.0.1:5432/ota'
export OTA_ALLOW_UNATTESTED_LOCAL=false
bun run --filter @ota/control-plane migrate
```

The `ota` schema must already exist and be owned by `ota_migrator`. Provision an organization out of band with the migrator/bootstrap role:

```sql
INSERT INTO ota.organizations (id, name, slug)
VALUES ('<organization-uuid>', 'Example organization', 'example');
```

Create a scoped admin token with the dedicated token provisioning credential. The runtime admin, client and attestation roles cannot mint tokens, and `ota_token_admin` cannot read or revoke existing tokens. The plaintext is printed once; only its SHA-256 hash is stored:

```sh
OTA_TOKEN_ORGANIZATION_ID='<organization-uuid>' \
OTA_TOKEN_NAME='local admin' \
OTA_TOKEN_SCOPES='ota.read,ota.apps.manage' \
bun run --filter @ota/control-plane create-token
```

To scope a token to one project, also set `OTA_TOKEN_PROJECT_ID`. Optional expiry is supplied as `OTA_TOKEN_EXPIRES_AT` (ISO 8601). A project-scoped token can only list that project and its applications and register runtimes for applications in that project.

Start the API with `bun run --filter @ota/control-plane dev`. The service listens on `127.0.0.1:8080` by default. `GET /healthz` is a process liveness check, `GET /readyz` checks migrations and verifies that the connected database role does not bypass RLS, and `GET /openapi.json` exposes generated OpenAPI documentation.

## API slice

- `GET/POST /api/v1/admin/projects` — `ota.read` / `ota.apps.manage`.
- `GET/POST /api/v1/admin/applications` — `ota.read` / `ota.apps.manage`.
- `POST /api/v1/admin/applications/{applicationId}/runtimes` — `ota.apps.manage`.
- `POST /api/v1/client/update-check` — public application ID for routing; no admin authentication.

Creating an application provisions `development`, `staging` and `production` environments and a matching channel for every selected platform. Runtime profiles are immutable and require an exact SHA-256 fingerprint.

Update-check verifies native client attestation before looking up the public application ID. Clients first call `POST /api/v1/client/attestation-challenge`, then submit a versioned Apple App Attest or Google Play Integrity proof bound to the one-time nonce and the complete normalized update request. The injected verifier must validate provider signatures, package/bundle identity, platform, signing certificate or Team ID, request hash and provider replay/counter rules. The server compares those verified claims with the immutable platform identity configuration before serving any release data. The process wires the real Apple verifier and the optional Google ADC decoder. Missing provider configuration fails closed. An explicit local-only bypass is available only when `OTA_ALLOW_UNATTESTED_LOCAL=true`, `NODE_ENV` is not production, the request uses the `development` environment and the peer IP is loopback.

Update-check returns `no-update` when attestation passes and no eligible active deployment exists. If a deployment exists, both a real Ed25519 signer and artifact storage implementation must be injected. The interfaces require RFC 8785 canonicalization, detached Ed25519 signatures and HTTPS download URLs expiring within five minutes and no later than the deployment expiry. HTTP download URLs are accepted only for loopback hosts in non-production mode. If either integration is absent or returns invalid data, the API fails closed with `503`; it never fabricates signatures or download URLs.

Distribution profiles are controlled (`internal`, `app-store-public`, `google-play-public`) and change classes are constrained in PostgreSQL and the protocol. Native, permission and SDK changes are always rejected for OTA. Internal deployments can proceed after attestation; public store profiles require an injected policy evaluator that returns an approval ID and policy version. Public profiles fail closed when that evaluator is absent.

Runtime registration accepts a signed, versioned build descriptor. The route is disabled until a `RuntimeDescriptorVerifier` is injected; that verifier must validate trusted build provenance and recompute the SHA-256 fingerprint from canonical descriptor bytes. A caller-provided fingerprint is never trusted directly. Application platform records require the bundle identifier/package name and App Attest Team ID/environment or Play Integrity signing-certificate SHA-256 digest used to compare verified native identity claims.

Signed release manifests and deployment envelopes are immutable. Runtime profiles, artifacts, release-artifact links, platform identity records, channels, environments, client events and audit records cannot be rewritten. Release/deployment status changes are constrained by database triggers; rollout/pause/resume changes require a new higher-sequence deployment and superseding the prior active row.

## Tests

Unit tests run with `bun test`. Database integration tests are enabled when `TEST_DATABASE_URL` is set. Point it at a disposable PostgreSQL database using the restricted `ota_admin` role. Set `TEST_CLIENT_DATABASE_URL`, `TEST_ATTESTATION_DATABASE_URL`, `TEST_MIGRATOR_DATABASE_URL` and `TEST_TOKEN_ADMIN_DATABASE_URL` to their matching restricted roles. Migrations/fixtures use `ota_migrator`, token creation tests use `ota_token_admin`, admin routes use `ota_admin`, public client routes use `ota_client`, and App Attest enrollment writes use `ota_attestation`. This exercises forced RLS with the actual service roles. Do not point these URLs at production or a shared environment.

```sh
TEST_DATABASE_URL='postgresql://ota_admin:...@127.0.0.1:5432/ota_test' \
TEST_CLIENT_DATABASE_URL='postgresql://ota_client:...@127.0.0.1:5432/ota_test' \
TEST_ATTESTATION_DATABASE_URL='postgresql://ota_attestation:...@127.0.0.1:5432/ota_test' \
TEST_MIGRATOR_DATABASE_URL='postgresql://ota_migrator:...@127.0.0.1:5432/ota_test' \
TEST_TOKEN_ADMIN_DATABASE_URL='postgresql://ota_token_admin:...@127.0.0.1:5432/ota_test' \
bun run --filter @ota/control-plane test
```

Production migration execution must use `MIGRATOR_DATABASE_URL`; the server must use the separate restricted admin, client and attestation roles through their corresponding database URLs.
