# Patch Radar

Integrated vulnerability monitoring pipeline and Streamlit dashboard backed by **MongoDB** (no S3 required), structured for containerized deployment with Docker.

## Architecture

```text
Public CVE Feeds (NVD, CISA KEV, GHSA, BSI, EUVD, CIRCL)
        │
        ▼
  pipeline/pipeline.py ──reads SBOMs──▶ MongoDB (`sboms` collection) ◀── data/sboms/*.cdx.json (via seed_sboms.py)
        │                                       ▲
        └──writes JSON reports──────────────────┼──▶ MongoDB (`security_reports` collection)
                                                │
                                        frontend/app.py (Streamlit UI)
```

### Backend Pipeline Flow

![Backend Pipeline Flowchart](flowchart.png)

## Directory Layout

```text
patch-radar/
├── docker-compose.yml         # Isolated containers: mongodb, backend (10m scheduler), frontend
├── compose.podman.yml         # Bridge-free Compose file for rootless Podman (network_mode: host)
├── .dockerignore
├── flowchart.png              # Backend pipeline flowchart (editable source: flowchart.svg)
├── demo-match-portal-1.0.0.cdx.json  # Test CycloneDX SBOM for manual upload & match testing
├── shared/
│   └── mongo_store.py         # Shared MongoDB client, SBOM & report storage helpers
├── pipeline/
│   ├── Dockerfile             # Backend container image (scheduler + SBOM seeder + pipeline)
│   ├── requirements.txt       # Minimal dependencies for the backend container
│   ├── scheduler.py           # Long-running loop: seeds SBOMs & runs pipeline every 10 min
│   ├── seed_sboms.py          # Port CycloneDX SBOMs from data/sboms/ into MongoDB
│   ├── cve_watcher.py         # Stage 1: Collect & enrich CVEs from public sources
│   ├── matcher.py             # Core vendor/product normalization & aliasing
│   ├── match_project.py       # CycloneDX SBOM-to-CVE product matcher
│   ├── match_sboms.py         # Stage 2: Load SBOMs from MongoDB & match CVEs
│   ├── generate_report.py     # Stage 3: Generate structured JSON remediation report
│   └── pipeline.py            # End-to-end runner (Stages 1–4 -> MongoDB)
├── frontend/
│   ├── Dockerfile             # Streamlit UI container image
│   ├── requirements.txt       # Dependencies for the Streamlit UI container
│   ├── app.py                 # Streamlit UI (Issues, Softwares + SBOM upload, Sources)
│   └── issues.py              # Security findings view reading from MongoDB
├── data/
│   └── sboms/                 # 30 bundled CycloneDX 1.5 SBOMs ready to seed MongoDB
├── tests/                     # Unit tests for shared, pipeline, and frontend modules
├── requirements.txt           # Combined dependencies for local development
└── .env.example               # Environment variable template
```

## Configuration

Copy `.env.example` or pass environment variables directly to your containers:

| Variable | Default | Used by | Description |
|---|---|---|---|
| `MONGO_URI` (`MONGODB_URI`) | `mongodb://localhost:27017` | pipeline, frontend | MongoDB connection string (e.g. `mongodb://mongodb:27017` in Docker) |
| `MONGO_DB` (`MONGODB_DB`) | `patch_radar` | pipeline, frontend | MongoDB database name |
| `MONGO_SBOM_COLLECTION` | `sboms` | pipeline, frontend | Collection storing CycloneDX SBOM documents |
| `MONGO_REPORT_COLLECTION` | `security_reports` | pipeline, frontend | Collection storing generated security reports |
| `MONGO_TIMEOUT` | `30` | frontend | MongoDB timeout in seconds |
| `OPENAI_API_KEY` | *(required for report LLM)* | pipeline | API key for remediation report generation |
| `OPENAI_MODEL` | `gpt-4o-mini` | pipeline | OpenAI model name |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | pipeline | OpenAI-compatible API base URL |
| `CVE_CACHE_DIR` | `pipeline/.cve_cache` | pipeline | Directory for incremental CVE source cache |
| `NVD_API_KEY` | *(optional)* | pipeline | NVD API key for higher rate limits |
| `GITHUB_TOKEN` | *(optional)* | pipeline | GitHub token for GHSA rate limits |

## Usage

### 1. Port bundled SBOMs into MongoDB
Idempotent upsert (creates indexes on `sboms(name, version)` and `security_reports(last_modified)`):
```bash
python3 pipeline/seed_sboms.py
# Or specify a custom directory / MongoDB URI:
python3 pipeline/seed_sboms.py data/sboms --mongo-uri mongodb://mongodb:27017
```

### 2. Run the vulnerability pipeline
```bash
export OPENAI_API_KEY="sk-..."
export MONGO_URI="mongodb://localhost:27017"
python3 pipeline/pipeline.py --hours 24 --skip-incomplete --out-dir ./output
```

### 3. Run the Streamlit frontend
```bash
export MONGO_URI="mongodb://localhost:27017"
streamlit run frontend/app.py --server.address=0.0.0.0 --server.port=8501
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Running with Docker or Podman

All images use fully qualified `docker.io/library/...` base names and named volumes, so the same `docker-compose.yml` works with both **Docker Compose** and **Podman Compose**.

The stack runs two isolated application containers plus MongoDB:
- **`backend`**: Seeds the 30 bundled SBOMs on startup and runs the vulnerability pipeline every **10 minutes** (`PIPELINE_INTERVAL_SECONDS=600`) while running. Exposes no host ports.
- **`frontend`**: Runs the Streamlit UI on port `8501`, reading SBOMs and reports from MongoDB only.
- **`mongodb`**: Persistent database container shared by `backend` and `frontend` over `patch-radar-net`.

1. Create `.env` from the template and set `OPENAI_API_KEY`:
   ```bash
   cd patch-radar
   cp .env.example .env
   # Edit .env and set OPENAI_API_KEY=sk-...
   ```

2. Build and start everything:
   ```bash
   # Docker:
   docker compose up --build

   # Podman (standard):
   podman compose up --build

   # Rootless Podman without kernel bridge support (`netavark: create bridge` os error 95):
   podman compose -f compose.podman.yml up --build
   ```

3. Open the dashboard at `http://localhost:8501`.

4. Trigger an immediate one-off pipeline run with custom options (without stopping the 10-minute backend):
   ```bash
   # Docker:
   docker compose run --rm --entrypoint python3 backend pipeline/pipeline.py --hours 72 --no-cache --out-dir /data/output

   # Podman:
   podman compose run --rm --entrypoint python3 backend pipeline/pipeline.py --hours 72 --no-cache --out-dir /data/output
   ```

5. Stop everything (keep MongoDB data volume; add `-v` to wipe volumes):
   ```bash
   docker compose down   # or: podman compose -f compose.podman.yml down
   ```

## Testing with the Demo SBOM

If the recent 24-hour CVE feed has no matches against the 30 seeded bank SBOMs, you can use the bundled test SBOM [`demo-match-portal-1.0.0.cdx.json`](demo-match-portal-1.0.0.cdx.json) to test CVE matching and report generation end-to-end:

1. Open the frontend at `http://localhost:8501` and go to the **Softwares** tab.
2. Expand **Upload CycloneDX SBOM to MongoDB**, select `demo-match-portal-1.0.0.cdx.json`, and click **Save SBOM**.
3. At the top of the page, leave **Full 24h rescan (ignore cache)** checked and click **▶ Run pipeline now**.
4. Once the status bar shows the run completed (ensure `OPENAI_API_KEY` is set in `.env`), open the **Issues** tab to inspect the matched CVE cards.
