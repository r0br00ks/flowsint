#!/usr/bin/env bash
# 3-2-1 Backup for the Shared Kali Arsenal Container (Git + Google Drive + Bunny Storage).
# Never hardcode secrets here; Bunny credentials load from /root/.secrets/bunny.env if present.
#
# Required env / config on Dockerfarm:
#   - rclone remote for Google Drive (default: GDRIVE_REMOTE=gdrive:Backups/kali-arsenal)
#   - Optional /root/.secrets/bunny.env with BUNNY_STORAGE_ZONE, BUNNY_STORAGE_HOST, BUNNY_ACCESS_KEY
set -euo pipefail

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK_DIR="/tmp/kali-arsenal-backup-${STAMP}"
CUSTOM_DIR="/opt/kali-arsenal/custom-tools"
IMAGE_NAME="kali-arsenal:latest"
GDRIVE_REMOTE="${GDRIVE_REMOTE:-gdrive:Backups/kali-arsenal}"

mkdir -p "${WORK_DIR}"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "[1/4] Exporting Docker image ${IMAGE_NAME}..."
IMG_ARCHIVE="${WORK_DIR}/kali-arsenal-image-${STAMP}.tar.zst"
docker save "${IMAGE_NAME}" | zstd -T0 -3 -o "${IMG_ARCHIVE}"

echo "[2/4] Archiving custom tools from ${CUSTOM_DIR}..."
TOOLS_ARCHIVE="${WORK_DIR}/kali-arsenal-custom-tools-${STAMP}.tar.zst"
mkdir -p "${CUSTOM_DIR}"
tar -C "${CUSTOM_DIR}" -cf - . | zstd -T0 -3 -o "${TOOLS_ARCHIVE}"

echo "[3/4] Uploading to Google Drive (${GDRIVE_REMOTE})..."
if command -v rclone >/dev/null 2>&1; then
  rclone copy "${IMG_ARCHIVE}" "${GDRIVE_REMOTE}/" --progress
  rclone copy "${TOOLS_ARCHIVE}" "${GDRIVE_REMOTE}/" --progress
  echo "  -> Google Drive upload complete."
else
  echo "  -> WARNING: rclone not installed; skipped Google Drive upload."
fi

echo "[4/4] Uploading to Bunny Storage..."
if [ -f /root/.secrets/bunny.env ]; then
  # shellcheck disable=SC1091
  source /root/.secrets/bunny.env
fi
if [ -n "${BUNNY_STORAGE_ZONE:-}" ] && [ -n "${BUNNY_ACCESS_KEY:-}" ]; then
  BUNNY_HOST="${BUNNY_STORAGE_HOST:-storage.bunnycdn.com}"
  for f in "${IMG_ARCHIVE}" "${TOOLS_ARCHIVE}"; do
    base="$(basename "$f")"
    curl -fsS -X PUT \
      -H "AccessKey: ${BUNNY_ACCESS_KEY}" \
      -H "Content-Type: application/octet-stream" \
      --data-binary "@${f}" \
      "https://${BUNNY_HOST}/${BUNNY_STORAGE_ZONE}/kali-arsenal/${base}"
    echo "  -> Uploaded ${base} to Bunny."
  done
else
  echo "  -> INFO: /root/.secrets/bunny.env not configured yet; skipped Bunny upload."
fi

echo "Done! 3-2-1 state: Source in Git (deploy/kali-arsenal/), archives pushed to configured remotes."
