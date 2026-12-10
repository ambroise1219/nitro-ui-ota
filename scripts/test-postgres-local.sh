#!/usr/bin/env bash
# Never connects to a pre-existing server. Requires PostgreSQL 17 and Python 3.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -n "${PG_BIN:-}" ]]; then export PATH="$PG_BIN:$PATH"; fi
for executable in initdb pg_ctl psql createdb python3 bun; do command -v "$executable" >/dev/null; done
root=$(mktemp -d "${TMPDIR:-/tmp}/ota-pg.XXXXXX")
cleanup() {
  if [[ -f "$root/data/postmaster.pid" ]]; then pg_ctl -D "$root/data" -m immediate -w stop >/dev/null || true; fi
  rm -rf -- "$root"
}
trap cleanup EXIT
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
# Short socket path avoids macOS UNIX socket length limits. TCP is loopback-only.
mkdir "$root/socket"
initdb -D "$root/data" -U ota_bootstrap --auth-local=trust --auth-host=scram-sha-256 >"$root/init.log"
pg_ctl -D "$root/data" -l "$root/postgres.log" -o "-h 127.0.0.1 -p $port -k '$root/socket'" -w start >/dev/null
createdb -h "$root/socket" -p "$port" -U ota_bootstrap ota_test
export POSTGRES_DB=ota_test NODE_ENV=test
for role in admin client attestation migrator token_admin; do
  upper=$(printf '%s' "$role" | tr '[:lower:]' '[:upper:]')
  user="ota_$role"
  password="${user}_test_only"
  export "POSTGRES_${upper}_USER=$user" "POSTGRES_${upper}_PASSWORD=$password"
  url="postgresql://$user:$password@127.0.0.1:$port/ota_test"
  if [[ "$role" == admin ]]; then
    export DATABASE_URL="$url" TEST_DATABASE_URL="$url"
  else
    export "${upper}_DATABASE_URL=$url" "TEST_${upper}_DATABASE_URL=$url"
  fi
done
psql -h "$root/socket" -p "$port" -U ota_bootstrap -d ota_test -f infra/postgres/init/001-roles.sql >/dev/null
bun test --timeout 30000 "$@"
