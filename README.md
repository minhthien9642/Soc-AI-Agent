# SOC AI Agent

**A local SOC analyst workspace for alert triage, evidence-based investigation, incident correlation, and human review.**

SOC AI Agent is a research platform that helps analysts organize security alerts, gather available context, inspect investigation evidence, and review AI-assisted findings. It combines a Python API and worker, a LangGraph investigation workflow, SQLite persistence, a web dashboard, and optional integrations with OpenSearch, n8n, and a locally hosted model.

> **Research scope:** the application processes alerts and context made available to it. It is not a replacement for a SIEM, endpoint telemetry, or analyst judgment. An AI assessment is a suggestion that must be reviewed against its evidence.

## What it does

- Accepts normalized alert events through an authenticated intake workflow and prevents duplicate ingestion when a stable source event identity is provided.
- Stores alerts, cases, investigation runs, evidence, reviews, audit records, and integration work in SQLite.
- Runs bounded AI-assisted investigations using LangGraph and a configurable local or OpenAI-compatible model endpoint.
- Applies an allowlisted tool catalog, input validation, execution limits, and evidence provenance when gathering context.
- Correlates related alerts into cases and presents timelines, entity relationships, and investigation traces.
- Separates AI findings from analyst decisions and supports role-based review and approval workflows.
- Provides a read-only analyst assistant that can answer from stored SOC records and retrieved references.
- Integrates with n8n for intake and playbook routing, and can use OpenSearch context and optional threat-intelligence providers when configured.

## Architecture

For the source-verified end-to-end workflow, n8n routes, LangGraph nodes, dashboard views, and implementation boundaries, see [ARCHITECTURE.md](ARCHITECTURE.md).

The end-to-end flow is documented in [ARCHITECTURE.md](ARCHITECTURE.md).

The application can consume Wazuh- or Sysmon-shaped alert data after it has been mapped to the intake contract. The current workflow does not continuously poll every SIEM index: an upstream connector or configured findings puller must provide the alert event. OpenSearch context lookup is separately configurable and read-only.

## Screenshots

These screenshots show the analyst interface with local demonstration records. They illustrate product behavior and are not model-accuracy or production-performance measurements.

### Alert review

![Alert details with evidence and an AI assessment awaiting analyst review](assets/screenshots/alert-review.png)

### Case evidence map

![Case graph showing recorded device, account, and process relationships](assets/screenshots/case-evidence-map.png)

### Grounded analyst assistant

![Analyst assistant answer with links to stored evidence](assets/screenshots/grounded-assistant.png)

## Technology

| Area | Technologies |
| --- | --- |
| API and runtime | Python 3.11–3.13, FastAPI, Uvicorn |
| Investigation | LangGraph, configurable model provider, bounded tool execution |
| Persistence | SQLite |
| Analyst interface | React, Vite, XYFlow |
| Integrations | n8n; optional OpenSearch and threat-intelligence APIs |
| Local model runtime | llama.cpp launcher configuration; Ollama and OpenAI-compatible endpoints are also supported by runtime settings |

## Repository layout

```text
src/socai/       API, ingestion, investigation, cases, storage, and integrations
viewer/          React analyst dashboard
scripts/          Runtime, deployment, and maintenance commands
config/           Model and OpenSearch configuration templates
n8n/              Workflow documentation and exported workflows
tests/            Unit and integration tests
assets/           README screenshots
```

Local research notes, lab material, and experiment artifacts are intentionally excluded from Git by `.gitignore` (`docs/`, `lab/`, and `experiments/`).

## Requirements

For the primary Windows launcher:

- Windows PowerShell
- Python 3.11–3.13 and [uv](https://docs.astral.sh/uv/)
- Node.js/npm and an available n8n installation
- A local model runtime and model files matching the checked-in configuration if using `run.ps1`
- OpenSearch only when using the SIEM connector or OpenSearch context features

The lightweight runtime can be run without starting a model or n8n; configure integrations only when needed.

## Getting started (Windows)

### 1. Install Python dependencies and build the dashboard

```powershell
uv sync --frozen
cd viewer
npm ci
npm run build
cd ..
```

### 2. Start the API and dashboard

```powershell
.\run-soc.ps1
```

On first start, the launcher creates missing local service keys and stores them in `.env`. Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in with `SOC_RUNTIME_API_KEY` from that local file. Keep `.env` private.

### 3. Start the integrated local stack (optional)

When the configured local model runtime, n8n, and any required OpenSearch service are installed and available, start the full launcher from the repository root:

```powershell
.\run.ps1
```

The launcher supports `gemma`, `qwen`, and `tini` candidates. For example:

```powershell
.\run.ps1 -Candidate qwen -ContextTokens 16384
```

Use `Ctrl+C` in the launcher window to stop services started by that invocation. Existing services that the launcher reuses are left running. Model files and SQLite data are preserved.

## Configuration

Copy `.env.example` to `.env` when configuring integrations manually. The runtime also creates missing local keys during bootstrap. Set only the values required by the services you intend to use.

| Configuration area | Examples |
| --- | --- |
| Runtime authentication and storage | `SOC_RUNTIME_API_KEY`, `SOC_RUNTIME_DB` |
| Model provider | `SOC_RUNTIME_MODEL_PROVIDER`, `SOC_RUNTIME_MODEL_BASE_URL`, `SOC_RUNTIME_MODEL_NAME` |
| OpenSearch context | `SOC_OPENSEARCH_ENABLED`, `SOC_OPENSEARCH_URL`, credentials and index settings |
| n8n integration | `N8N_BASE_URL`, `N8N_API_KEY`, runtime and ingest keys |
| Threat intelligence | VirusTotal and AbuseIPDB keys, if enabled |
| Notifications | Telegram settings, if enabled |

Never commit `.env`, API keys, tokens, passwords, private model files, or runtime databases. `.env.example` contains placeholders and safe defaults; review it before sharing any configuration changes.

## Security and operational boundaries

- Investigation tools are allowlisted and bounded; alert content is treated as untrusted input.
- The investigation workflow gathers and analyzes evidence. It does not provide an unrestricted shell or arbitrary URL-fetch tool.
- Response actions require human review and approval. A proposed or approved response is not proof that an external system executed it.
- AI assessments and analyst verdicts are stored separately. Missing telemetry, tool errors, or unavailable models must not be interpreted as proof that an event is benign.
- The default deployment is local and single-host; do not expose it to an untrusted network without an explicit security review and suitable deployment controls.

