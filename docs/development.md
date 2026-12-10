# Local development

This repository is an open-source OTA platform. The local dependency stack is intentionally small: a dedicated PostgreSQL database for Control Plane development and RustFS for S3-compatible artifact storage. The architecture does not include Redis in the first milestone.

## Requirements

- Docker Engine or Docker Desktop with the Docker Compose plugin.
- Bun 1.4.5.
- Node.js 22 or newer for packages and tools that use Node directly.

## Start the local dependencies

From the repository root:

```sh
./scripts/dev-deps.sh start
```

On first use, the script copies `.env.example` to `.env` and restricts the file permissions. Review the values before starting services. The sample credentials are for local development only; keep `.env` out of Git and never reuse these credentials in a shared or production environment.

The services are published on loopback only:

| Service | Host endpoint | Container endpoint |
|---|---|---|
| PostgreSQL | `127.0.0.1:54329` | `postgres:5432` |
| S3 API | `http://127.0.0.1:9000` | `http://rustfs:9000` |
| RustFS console | `http://127.0.0.1:9001` | `http://rustfs:9001` |

The PostgreSQL and RustFS data directories use named Docker volumes. PostgreSQL initializes six roles: `ota_bootstrap` (local provisioning only), `ota_migrator` (schema owner), `ota_admin` (authenticated management), `ota_client` (client update delivery and events), `ota_attestation` (challenge and native key verification state), and `ota_token_admin` (token provisioning). All non-bootstrap roles are non-superuser, NOINHERIT and NOBYPASSRLS. The migration grants explicit object privileges; bootstrap does not grant blanket table access. RustFS runs as UID/GID `10001:10001`; a one-shot helper initializes the ownership of its named volumes.

Open the RustFS console at `http://127.0.0.1:9001` and sign in with `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` from `.env`. Create the private bucket named by `S3_BUCKET` (default: `ota-artifacts`) before running code that uploads artifacts.

## Environment variables

| Variable | Purpose | Local example |
|---|---|---|
| `DATABASE_URL` | Administrative API role | `postgresql://ota_admin:...@127.0.0.1:54329/ota_dev` |
| `CLIENT_DATABASE_URL` | Client update delivery role | `postgresql://ota_client:...@127.0.0.1:54329/ota_dev` |
| `ATTESTATION_DATABASE_URL` | Native attestation role | `postgresql://ota_attestation:...@127.0.0.1:54329/ota_dev` |
| `MIGRATOR_DATABASE_URL` | PostgreSQL connection string for schema migrations | `postgresql://ota_migrator:...@127.0.0.1:54329/ota_dev` |
| `TOKEN_ADMIN_DATABASE_URL` | PostgreSQL connection string for one-time API-token provisioning | `postgresql://ota_token_admin:...@127.0.0.1:54329/ota_dev` |
| `POSTGRES_DB` | Database created by the local PostgreSQL image | `ota_dev` |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` | Bootstrap superuser credentials; reserve for local administration | `ota_bootstrap` / local-only password |
| `POSTGRES_ADMIN_USER` / `POSTGRES_ADMIN_PASSWORD` | Dedicated admin role credentials | `ota_admin` / local-only password |
| `POSTGRES_CLIENT_USER` / `POSTGRES_CLIENT_PASSWORD` | Dedicated client role credentials | `ota_client` / local-only password |
| `POSTGRES_ATTESTATION_USER` / `POSTGRES_ATTESTATION_PASSWORD` | Dedicated attestation role credentials | `ota_attestation` / local-only password |
| `POSTGRES_MIGRATOR_USER` / `POSTGRES_MIGRATOR_PASSWORD` | Credentials used by the migration runner | `ota_migrator` / local-only password |
| `POSTGRES_TOKEN_ADMIN_USER` / `POSTGRES_TOKEN_ADMIN_PASSWORD` | Credentials used only by the API-token provisioning command | `ota_token_admin` / local-only password |
| `POSTGRES_PORT` | Host port bound to loopback | `54329` |
| `S3_ENDPOINT` | S3 endpoint used by processes on the host | `http://127.0.0.1:9000` |
| `S3_REGION` | S3 signing region | `us-east-1` |
| `S3_BUCKET` | Private artifact bucket to create in RustFS | `ota-artifacts` |
| `S3_ACCESS_KEY_ID` | Local RustFS access key | `ota-local-dev` |
| `S3_SECRET_ACCESS_KEY` | Local RustFS secret key | `ota-local-dev-secret-change-me` |
| `S3_FORCE_PATH_STYLE` | Use path-style S3 requests for local storage | `true` |
| `S3_PORT` / `S3_CONSOLE_PORT` | Host ports bound to loopback | `9000` / `9001` |

Processes running on the host should use `S3_ENDPOINT`. Containers attached to this Compose project should use `http://rustfs:9000`; `127.0.0.1` inside a container refers to that container itself.

The `.env.example` file contains deliberately non-production values. Replace them with other local-only values before sharing a development machine. Production credentials must be injected by the deployment environment or a secret manager and must never be committed.

## Database migrations

The initialization script runs only on an empty PostgreSQL volume. Use `MIGRATOR_DATABASE_URL` for migrations, `TOKEN_ADMIN_DATABASE_URL` for token provisioning, and the three separate runtime URLs for the service. Existing volumes from the older `ota_app` layout require a separately authorized role migration; do not reset them automatically. Keep applied migrations immutable.

To inspect the local database directly:

```sh
docker compose --env-file .env -f infra/compose.yaml exec postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

## Tests and workspace checks

Install dependencies from the repository root:

```sh
if [ -f bun.lock ] || [ -f bun.lockb ]; then
  bun install --frozen-lockfile
else
  bun install --no-save
fi
```

Run the workspace checks from the repository root:

```sh
bun run --filter '*' --if-present lint
bun run --filter '*' --if-present typecheck
bun test --pass-with-no-tests
bun run --filter '*' --if-present build
```

Workspace lint, typecheck, and build scripts run when a package provides them. The test command uses Bun's test runner and succeeds on the initial repository skeleton when no tests exist; once tests are added, failures remain fatal. Integration tests use `TEST_DATABASE_URL` (admin), `TEST_CLIENT_DATABASE_URL`, `TEST_ATTESTATION_DATABASE_URL`, `TEST_MIGRATOR_DATABASE_URL` and `TEST_TOKEN_ADMIN_DATABASE_URL`, pointing exclusively to a disposable test database. CI provisions these roles and sets all five URLs. The root manifest currently has a minimal script set; these explicit workspace commands also work before every package has declared all four scripts.

## Start, stop, inspect, and reset

```sh
./scripts/dev-deps.sh status
./scripts/dev-deps.sh logs
./scripts/dev-deps.sh logs postgres
./scripts/dev-deps.sh stop
```

`stop` preserves all named volumes. To remove the local database and object data and recreate empty services, run:

```sh
./scripts/dev-deps.sh reset
```

**Destructive operation:** `reset` deletes the PostgreSQL data, RustFS objects, and RustFS logs stored in the named volumes. It requires an interactive confirmation: type `RESET` when prompted. Use `stop` if you only want to stop the containers while preserving data. The same warning is available with `./scripts/dev-deps.sh help`.

## Container image and application build

The local object store uses the pinned `rustfs/rustfs:1.0.5` image. PostgreSQL is pinned to `postgres:17.12-alpine3.25`. The RustFS service settings and readiness check follow the [upstream Docker quick start](https://github.com/rustfs/rustfs#2-docker-quick-start-option-2) and [upstream Compose example](https://github.com/rustfs/rustfs/blob/main/docker-compose-simple.yml). Update image versions deliberately and validate the Compose health checks when changing them.

There is no Control Plane application package in this baseline, so an application Dockerfile would require guessing its future build layout. Add a Control Plane Dockerfile with that package once its entry point and build output are established.
