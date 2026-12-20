# Repo Security Guard

A localhost-only web dashboard built with **Python 3.12 stdlib** (zero extra packages needed) to audit owned GitHub repositories using the **CodeMender MCP Server** from [`avnit/Lab07-codemender-deploy-02`](https://github.com/avnit/Lab07-codemender-deploy-02), with an optional built-in quick scanner fallback.

## Scan Engines

### 1. CodeMender MCP (default)
Connects over Streamable HTTP (`/mcp`) to your deployed `codemender-mcp` service (Cloud Run, GKE, or local kind port-forward):
- **Health check** (`GET /healthz`)
- **Dispatch scans** (`cm_find`) across explicit target repos (e.g. `avnit/Lab07-codemender-deploy-02`) or auto-discovered owned GitHub repos
- **Poll progress** (`cm_job_status`) and **ingest findings** (`cm_list_findings`)
- **Browse existing BigQuery findings** without launching new jobs
- **Triage actions** directly in the finding detail drawer: `cm_validate` (sandbox exploitability check), `cm_fix` (generate patch PR), and `cm_get_finding` (refresh patch diff & PR URL)

### 2. Built-in quick scanner (optional fallback)
Lightweight offline/direct GitHub API scanner for secrets (redacted), risky code patterns, repo hygiene, and dependency CVEs (OSV.dev).

## Run

```powershell
cd C:\Users\abamb\.gemini\antigravity\scratch\repo-security-guard
python server.py
```

Open `http://127.0.0.1:8765` in your browser.

## Security Design

- Binds strictly to `127.0.0.1` (configurable via `PORT` env var).
- GitHub PAT and `CM_MCP_AUTH_TOKEN` stay strictly in memory for the request/session, never written to disk, logged, or placed in `localStorage`.
- CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and same-origin POST validation.
- Safe DOM rendering (`textContent`, zero `innerHTML`) and CSV formula-injection neutralization.

## Tests

```powershell
python -m unittest discover -v
```
