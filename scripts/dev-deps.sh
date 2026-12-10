#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
ENV_EXAMPLE="$ROOT_DIR/.env.example"
COMPOSE_FILE="$ROOT_DIR/infra/compose.yaml"

usage() {
  cat <<'HELP'
Usage: ./scripts/dev-deps.sh <command>

Commands:
  start, up     Start PostgreSQL and local S3 storage.
  stop, down    Stop the services and keep their named volumes.
  status        Show service state and health.
  logs [name]   Follow logs for all services or one service.
  reset         DELETE all local PostgreSQL and RustFS data, then start fresh.
  help          Show this help.

WARNING: reset is destructive. It removes the PostgreSQL, RustFS data, and
RustFS log volumes. The command requires typing RESET before it proceeds.
Use stop/down when you only want to stop services and preserve local data.
HELP
}

ensure_env() {
  if [[ ! -f "$ENV_FILE" ]]; then
    if [[ ! -f "$ENV_EXAMPLE" ]]; then
      printf 'Missing %s\n' "$ENV_EXAMPLE" >&2
      exit 1
    fi

    umask 077
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    printf 'Created %s from .env.example. Review the local-only values before use.\n' "$ENV_FILE"
  fi
}

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

require_docker_compose() {
  if ! command -v docker >/dev/null 2>&1; then
    printf 'Docker is required but was not found on PATH.\n' >&2
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    printf 'Docker Compose plugin is required.\n' >&2
    exit 1
  fi
}

command_name="${1:-help}"
if [[ $# -gt 0 ]]; then
  shift
fi

case "$command_name" in
  help|-h|--help)
    usage
    ;;
  start|up)
    require_docker_compose
    ensure_env
    compose up -d
    ;;
  stop|down)
    require_docker_compose
    ensure_env
    compose down --remove-orphans
    ;;
  status)
    require_docker_compose
    ensure_env
    compose ps
    ;;
  logs)
    require_docker_compose
    ensure_env
    compose logs --follow "$@"
    ;;
  reset)
    require_docker_compose
    ensure_env
    printf '\nWARNING: this permanently deletes all local PostgreSQL and RustFS data volumes.\n'
    if [[ ! -t 0 ]]; then
      printf 'Refusing to reset without an interactive confirmation.\n' >&2
      exit 2
    fi
    read -r -p 'Type RESET to delete the volumes and recreate empty services: ' confirmation
    if [[ "$confirmation" != "RESET" ]]; then
      printf 'Reset cancelled.\n'
      exit 1
    fi
    compose down --volumes --remove-orphans
    compose up -d
    ;;
  *)
    printf 'Unknown command: %s\n\n' "$command_name" >&2
    usage >&2
    exit 2
    ;;
esac
