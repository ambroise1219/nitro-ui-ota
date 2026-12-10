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

The PostgreSQL and RustFS data directories use named Docker volumes. PostgreSQL initializes four roles: `ota_bootstrap` owns the local database and is used only for administration; `ota_migrator` owns the `ota` schema and creates schema objects; `ota_app` is the non-superuser, `NOBYPASSRLS` application role; and `ota_token_admin` is a separate, non-superuser, `NOBYPASSRLS`, `NOINHERIT` login for one-time API-token provisioning. The Control Plane migration grants `ota_token_admin` only schema usage, SELECT on organizations/projects, and INSERT on api_tokens/audit_events. It receives no schema ownership, CREATE, role membership, or general migration privileges. RustFS runs as UID/GID `10001:10001`; a one-shot helper initializes the ownership of its named data and log volumes before the service starts.

Open the RustFS console at `http://127.0.0.1:9001` and sign in with `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` from `.env`. Create the private bucket named by `S3_BUCKET` (default: `ota-artifacts`) before running code that uploads artifacts.

## Environment variables

| Variable | Purpose | Local example |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection string for the non-superuser application role | `postgresql://ota_app:...@127.0.0.1:54329/ota_dev` |
| `MIGRATOR_DATABASE_URL` | PostgreSQL connection string for schema migrations | `postgresql://ota_migrator:...@127.0.0.1:54329/ota_dev` |
| `TOKEN_ADMIN_DATABASE_URL` | PostgreSQL connection string for one-time API-token provisioning | `postgresql://ota_token_admin:...@127.0.0.1:54329/ota_dev` |
| `POSTGRES_DB` | Database created by the local PostgreSQL image | `ota_dev` |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` | Bootstrap superuser credentials; reserve for local administration | `ota_bootstrap` / local-only password |
| `POSTGRES_APP_USER` / `POSTGRES_APP_PASSWORD` | Non-superuser credentials used by the Control Plane | `ota_app` / local-only password |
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

The architecture requires versioned SQL migrations against the dedicated PostgreSQL database. `infra/postgres/init/001-roles.sql` runs only when PostgreSQL initializes an empty data volume; it creates login roles with no superuser, database-creation, role-creation, replication, or RLS-bypass privileges. `ota_token_admin` also has `NOINHERIT`; the Control Plane migration supplies its narrow schema/table grants after creating the schema. These initialization scripts run only for a fresh volume. The Control Plane package and its migration runner have not been added to this repository baseline yet, so there is currently no migration command or schema to apply. When that package lands, its migration command should use `MIGRATOR_DATABASE_URL`, the token provisioning command should use `TOKEN_ADMIN_DATABASE_URL`, and the server should use `DATABASE_URL`. Keep applied migration files immutable and run migrations against the local database before starting the Control Plane.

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

Workspace lint, typecheck, and build scripts run when a package provides them. The test command uses Bun's test runner and succeeds on the initial repository skeleton when no tests exist; once tests are added, failures remain fatal. Integration tests should read `DATABASE_URL` and run against the dedicated local PostgreSQL service. CI provides the same PostgreSQL service for tests. The root manifest currently has a minimal script set; these explicit workspace commands also work before every package has declared all four scripts.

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
