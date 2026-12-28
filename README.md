# SentinelIQ

**An AI-assisted alert correlation and incident triage system for SOC analysts.**

SentinelIQ sits on top of an existing [Wazuh](https://wazuh.com/) deployment and turns a flood of raw security alerts into a short, ranked list of explained and prioritised incidents. The goal is to help SOC analysts focus on a manageable set of investigable incidents instead of reviewing hundreds of individual alerts.

> **Project status:** Working research/capstone prototype, validated end-to-end in an isolated lab environment. SentinelIQ is not a production-hardened product. See [Limitations](#limitations).

## What it does

1. **Ingests alerts** from the Wazuh Indexer (OpenSearch) through its REST API. SentinelIQ does not modify Wazuh.
2. **Correlates alerts** into incidents using the affected host and a five-minute time window.
3. **Scores incident priority** from 0–100 using an XGBoost regression model and five engineered features: alert count, maximum severity, distinct rule count, distinct source IPs, and time span.
4. **Explains priority scores** with SHAP (TreeExplainer), providing a feature-level breakdown rather than only a black-box score.
5. **Estimates prediction uncertainty** with conformal prediction using leave-one-out calibration (α = 0.10). When confidence is insufficient, the system abstains and flags the incident for analyst review.
6. **Maps incidents to MITRE ATT&CK** techniques using transparent, auditable rule-based matching against alert text.
7. **Generates plain-language summaries** with a locally run LLM through Ollama (Llama 3), so alert data is not sent to an external LLM service by this component.
8. **Captures analyst feedback**, including status changes, notes, and assignment. Feedback is stored but is not yet used to retrain the model.

The application is served through a FastAPI backend and a React dashboard, with services orchestrated using Docker Compose.

## Architecture

```text
Wazuh Agent → Wazuh Manager → Wazuh Indexer (OpenSearch, :9200)
                                      |
                                      v
                         FastAPI backend (Python / Uvicorn)
        +-------------------------------------------------------+
        | Ingestion → Correlation → Feature Engineering          |
        |      → XGBoost Priority Score → SHAP Explanation       |
        |      → Conformal Prediction (abstain if uncertain)     |
        |      → MITRE ATT&CK Mapping → LLM Summarisation        |
        +-------------------------------------------------------+
                                      |
                                      v
                         PostgreSQL 16
                  (alerts, incidents, SHAP values,
                    MITRE mappings, analyst feedback)
                                      |
                                      v
                         React SOC Dashboard
                              (analyst UI)
```

## Prerequisites

Before running SentinelIQ, you need:

- A running **Wazuh deployment** (Manager and Indexer) with alerts already flowing in. SentinelIQ reads alerts from the Indexer; it does not replace Wazuh. See the [Wazuh installation guide](https://documentation.wazuh.com/current/installation-guide/index.html).
- **Docker** and **Docker Compose** installed on the host running SentinelIQ.
- Network connectivity from that host to the Wazuh Indexer (port `9200` by default).

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/omya29/SentinelIQ.git
cd SentinelIQ
```

### 2. Configure the backend

Create your local environment file:

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env` and configure the following variables:

| Variable | Description |
| --- | --- |
| `WAZUH_INDEXER_URL` | Wazuh Indexer URL, for example `https://192.168.1.100:9200`. |
| `WAZUH_USER` / `WAZUH_PASSWORD` | Wazuh Indexer credentials. |
| `WAZUH_VERIFY_TLS` | Whether to verify the Indexer's TLS certificate (`true` or `false`). |
| `DATABASE_URL` | Database connection URL. Keep the default when using the bundled PostgreSQL container. |
| `OLLAMA_MODEL` | Local Ollama model name (defaults to `llama3`). |
| `API_KEY` | Optional shared API key. When set, API routes other than health checks require an `X-API-Key` header. |
| `MAX_INGEST_ALERTS` | Maximum number of alerts fetched per ingestion run (defaults to `50000`). |

**Keep credentials private.** Do not commit `backend/.env`, real passwords, API keys, or other secrets to Git.

### 3. Start the services

```bash
docker-compose up
```

This starts the four application services:

- PostgreSQL (schema initialised from `database/init.sql`)
- FastAPI backend (port `8000`)
- React dashboard (port `8080`)
- Ollama (port `11434`)

### 4. Download the LLM model

On the first run, pull the configured model into Ollama:

```bash
docker exec -it sentineliq-ollama ollama pull llama3
```

### 5. Open the dashboard

Visit [http://localhost:8080](http://localhost:8080). The dashboard connects to the backend to run the alert ingestion and incident-analysis workflow.

## API overview

The backend exposes its API on port `8000`. Key endpoints include:

| Endpoint | Purpose |
| --- | --- |
| `POST /alerts/ingest` | Pull alerts from the Wazuh Indexer. |
| `POST /incidents/correlate` | Group alerts into incidents by host and five-minute window. |
| `POST /incidents/score` | Calculate XGBoost priority scores. |
| `POST /incidents/explain` | Generate SHAP explanations for incidents. |
| `POST /incidents/classify-conformal` | Run leave-one-out conformal severity classification. |
| `POST /incidents/map-mitre` | Map alert text to MITRE ATT&CK techniques using rules. |
| `POST /incidents/summarize` | Generate plain-language summaries using the local LLM. |
| `GET /api/incidents` | List incidents for the dashboard. |
| `GET /api/dashboard/metrics` | Return aggregate dashboard metrics. |

Interactive API documentation is available through FastAPI at [http://localhost:8000/docs](http://localhost:8000/docs).

## Running tests

Install the backend dependencies and run the test suite:

```bash
cd backend
pip install -r requirements.txt
pytest tests/
```

## Evaluating conformal prediction

The evaluation script, `backend/evaluate.py`, measures leave-one-out, repeated-random-split, and temporal-split performance against a confidence-threshold baseline. It uses the incidents available in your database and does not fabricate evaluation metrics.

Run it from the backend directory:

```bash
cd backend
python evaluate.py --output results.json
```

## Limitations

SentinelIQ is a research and capstone prototype. Keep these limitations in mind before using it beyond a controlled lab:

- **Heuristic-derived training target:** The model is trained on a heuristic-derived priority target, not labels confirmed by SOC analysts.
- **Lab-scale validation:** The architecture is single-node and has not been load-tested beyond the lab environment.
- **Basic authentication:** The optional API key is one shared secret, not individual analyst authentication or role-based access control.
- **Limited MITRE coverage:** The current mapping uses a small, manually written set of patterns and is not a comprehensive ATT&CK technique library.
- **Feedback loop not closed:** Analyst feedback is stored but is not currently used for model retraining.
- **Developer-focused setup:** There is no packaged installer. Deployment currently requires cloning the repository, configuring the environment, and starting the Docker Compose services.

## Tech stack

| Area | Technologies |
| --- | --- |
| Backend | Python, FastAPI, Uvicorn, XGBoost, SHAP, psycopg2, Ollama |
| Database | PostgreSQL 16 |
| Frontend | React, Vite, TanStack Router |
| Infrastructure | Docker, Docker Compose |
| Security monitoring | Wazuh, OpenSearch |
| Lab environment | VMware Workstation, Kali Linux attacker VM, Ubuntu victim VM with Wazuh Agent, separate Wazuh server |

## License

No license has been specified yet. Unless a license is added, the repository's code is not explicitly licensed for reuse.

## Contact

**Om Borude**  
[omborude789@gmail.com](mailto:omborude789@gmail.com)
