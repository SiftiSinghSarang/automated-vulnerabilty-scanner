# Deployment & Operations Guide

## 1. Apple Silicon macOS Local Development Setup

### Prerequisites
- Python 3.12 (`/opt/homebrew/bin/python3.12`)
- Node.js 24 & npm
- Docker Desktop (with Apple Silicon ARM64 support)

### Backend Setup
```bash
cd backend
/opt/homebrew/bin/python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp ../.env.example ../.env
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://127.0.0.1:5173` in your browser. Vite automatically proxies `/api/*` and `/health` requests to `http://127.0.0.1:8000`.

### Running the Local Demo Lab Without Docker
Start the three controlled demo servers in separate terminals:
```bash
# Terminal 1: Intentionally misconfigured web app (port 8081)
python3 demo/insecure-app/app.py

# Terminal 2: Hardened comparison web app (port 8082)
python3 demo/secure-app/app.py

# Terminal 3: Local self-signed TLS demo server (port 8444)
backend/.venv/bin/python demo/tls/generate_certs.py
DEMO_PORT=8444 ENABLE_TLS=true TLS_CERT_FILE=demo/tls/certs/lab-cert.pem TLS_KEY_FILE=demo/tls/certs/lab-key.pem backend/.venv/bin/python demo/secure-app/app.py
```

---

## 2. Docker & Docker Compose Deployment (ARM64 Compatible)

All Docker images (`python:3.12-slim`, `node:22-alpine`, `nginx:1.27-alpine`) publish native `linux/arm64` manifests for Apple Silicon Macs as well as `linux/amd64` for CI/Linux hosts.

### Start Full Stack + Controlled Demo Lab
```bash
# Start Full Stack + Controlled Demo Lab (set AD_LAB_BIND_PASSWORD and AD_LAB_ADMIN_PASSWORD in .env first)
cp .env.example .env
docker compose up --build -d
```

### Check Health & Logs
```bash
docker compose ps
docker compose logs -f backend
```

### Endpoints Exposed (Bound to `127.0.0.1` Only)
- **VulnScope Dashboard**: `http://127.0.0.1:5173`
- **VulnScope Backend API Docs**: `http://127.0.0.1:8000/docs`
- **Demo Insecure App**: `http://127.0.0.1:8081` (or `http://insecure-app:8081` inside Docker network)
- **Demo Hardened App**: `http://127.0.0.1:8082` (or `http://secure-app:8082` inside Docker network)
- **Demo TLS Service**: `https://127.0.0.1:8444` (or `https://demo-tls:8444` inside Docker network)
- **Active Directory Lab DC (`ad-lab-dc`)**: `127.0.0.1:3389` (or `ad-lab-dc:3389` inside Docker network, `dc=vulnscope,dc=lab`)

> **Docker Networking Note**: When running VulnScope inside Docker Compose, the `backend` container resolves `insecure-app`, `secure-app`, and `demo-tls` via Docker's internal bridge DNS (`vulnscope_lab`). Target `http://insecure-app:8081`, `http://secure-app:8082`, and `https://demo-tls:8444` from the UI when running via Docker Compose!

### Stop & Clean Up
```bash
docker compose down        # Stops containers, preserves SQLite data volume
docker compose down -v     # Stops containers and removes persistent SQLite volume
```

### Troubleshooting
- **Port already in use**: Stop any local uvicorn/Vite process before `docker compose up`, or adjust host port mappings in `docker-compose.yml`.
- **Docker permission / daemon not running**: Ensure Docker Desktop is launched and `docker info` succeeds.

---

## 3. GitHub Actions DevSecOps CI/CD
The workflow in `.github/workflows/ci.yml` executes automatically on push and pull requests to `main` with minimal `contents: read` permissions:
1. **Backend Quality & Security Gate**: Ruff static linting -> Pytest + coverage XML upload -> `pip-audit` CVE scan of Python dependencies.
2. **Frontend Quality & Security Gate**: ESLint -> TypeScript typecheck (`tsc -b`) + Vite production bundle -> `npm audit --audit-level=high`.
