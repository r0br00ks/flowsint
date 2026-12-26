#!/usr/bin/env bash
# Automated Postgres + Neo4j backup for Flowsint on Dockerfarm -> local 7-day rolling + Bunny Storage.
# Never hardcode secrets; loads /root/.secrets/bunny.env (BUNNY_STORAGE_ZONE, BUNNY_STORAGE_HOST, BUNNY_ACCESS_KEY).
set -euo pipefail

APP_UUID="${FLOWSINT_APP_UUID:-98dgutgabl0vm8bskmhndola}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/opt/backups/flowsint"
mkdir -p "${BACKUP_DIR}"

PG_C="$(docker ps --filter "name=postgres-${APP_UUID}" --format "{{.Names}}" | head -n1)"
if [ -z "${PG_C}" ]; then
  echo "ERROR: Flowsint postgres container not found" >&2
  exit 1
fi

PG_FILE="${BACKUP_DIR}/flowsint-pg-${STAMP}.dump.gz"
NEO_FILE="${BACKUP_DIR}/flowsint-neo4j-${STAMP}.tar.gz"

echo "[1/4] Dumping Postgres from ${PG_C}..."
docker exec "${PG_C}" pg_dump -U flowsint -Fc flowsint | gzip -6 > "${PG_FILE}"

echo "[2/4] Archiving Neo4j volume (${APP_UUID}_neo4j-data)..."
docker run --rm \
  -v "${APP_UUID}_neo4j-data:/data:ro" \
  -v "${BACKUP_DIR}:/out" \
  alpine:3.20 \
  tar -czf "/out/$(basename "${NEO_FILE}")" -C /data .

echo "[3/4] Pruning local backups older than 7 days..."
find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'flowsint-*' -mtime +7 -delete

echo "[4/4] Uploading to Bunny Storage..."
if [ -f /root/.secrets/bunny.env ]; then
  # shellcheck disable=SC1091
  source /root/.secrets/bunny.env
fi

if [ -n "${BUNNY_STORAGE_ZONE:-}" ] && [ -n "${BUNNY_ACCESS_KEY:-}" ]; then
  BUNNY_HOST="${BUNNY_STORAGE_HOST:-storage.bunnycdn.com}"
  for f in "${PG_FILE}" "${NEO_FILE}"; do
    base="$(basename "$f")"
    curl -fsS -X PUT \
      -H "AccessKey: ${BUNNY_ACCESS_KEY}" \
      -H "Content-Type: application/octet-stream" \
      --data-binary "@${f}" \
      "https://${BUNNY_HOST}/${BUNNY_STORAGE_ZONE}/flowsint-backups/${base}" >/dev/null
    echo "  -> Uploaded ${base} to Bunny (${BUNNY_STORAGE_ZONE}/flowsint-backups/)."
  done
else
  echo "  -> WARNING: /root/.secrets/bunny.env missing or incomplete; local backup kept at ${BACKUP_DIR}."
fi

echo "Done: $(basename "${PG_FILE}"), $(basename "${NEO_FILE}")"
