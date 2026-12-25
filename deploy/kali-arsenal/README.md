# Shared Kali Arsenal Container (`kali-arsenal`)

Dedicated Kali Linux container on **Dockerfarm (`dockerops`)** that holds all custom scripts and CLI security/OSINT tools needed by **Flowsint** and any of Ronald's AI engines (Orca, Antigravity, Claude, Codex, Hermes, OpenCode, Muse) without bloating Flowsint's Celery image.

## Included Tools
- **Exploit / Vuln:** `exploitdb` (`searchsploit`), `nuclei`, `nikto`, `sqlmap`
- **Web / DNS / Recon:** `nmap`, `ffuf`, `gobuster`, `whatweb`, `wafw00f`, `sslscan`, `dnsrecon`, `dnstwist`, `whois`, `dnsutils`
- **OSINT Python venv (`/opt/arsenal-venv`):** `httpx`, `holehe`
- **Persistent Custom Tools:** `/opt/kali-arsenal/custom-tools` mounted at `/opt/custom-tools`

## Build & Start on Dockerfarm
```bash
docker compose -f deploy/kali-arsenal/docker-compose.yml up -d --build
```

## 3-2-1 Backup (Git + Google Drive + Bunny)
1. **Git (Source of Truth):** `deploy/kali-arsenal/` (`Dockerfile`, `docker-compose.yml`, `backup-321.sh`) + Flowsint overlay enrichers live in `r0br00ks/flowsint`.
2. **Google Drive + Bunny:** Run on Dockerfarm:
   ```bash
   bash deploy/kali-arsenal/backup-321.sh
   ```
   - Exports `kali-arsenal:latest` + `/opt/kali-arsenal/custom-tools` as `.tar.zst` archives.
   - Uploads to Google Drive via `rclone` (`GDRIVE_REMOTE`, default `gdrive:Backups/kali-arsenal`).
   - Uploads to Bunny Storage when `/root/.secrets/bunny.env` is configured (`BUNNY_STORAGE_ZONE`, `BUNNY_ACCESS_KEY`, optional `BUNNY_STORAGE_HOST`).

## Restore on a Fresh Host
- **From Git:** `docker compose -f deploy/kali-arsenal/docker-compose.yml up -d --build`
- **From GDrive / Bunny archive:**
  ```bash
  zstd -d -c kali-arsenal-image-<stamp>.tar.zst | docker load
  mkdir -p /opt/kali-arsenal/custom-tools
  zstd -d -c kali-arsenal-custom-tools-<stamp>.tar.zst | tar -C /opt/kali-arsenal/custom-tools -xf -
  ```
