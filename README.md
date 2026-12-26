# AGS Cloud V3 — Zero-Lag Encrypted Proxy & Device Shield

Black & Navy Blue command center built with FastAPI, SQLite WAL concurrency, and AES-256 encrypted RAM bootstrap delivery.

## Railway Deployment
1. Push all 5 files to a private GitHub repository.
2. Deploy on Railway via **New Project → Deploy from GitHub repo** (auto-builds via `Dockerfile` & `railway.json`).
3. Mount a **Volume** at `/data` and add environment variable `DB_PATH=/data/ags_cloud_v3.db`.
4. Generate a public domain in **Settings → Networking**.