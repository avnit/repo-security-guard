# Repo Security Guard

A localhost-only web dashboard built with **Python 3.12 stdlib** (zero extra packages needed) to audit every GitHub repository you own for:

1. **Hardcoded secrets** — AWS keys, GitHub tokens, Google/OpenAI/Anthropic/Stripe/Slack/SendGrid/npm/PyPI/HF tokens, private keys, JWTs, database URIs with embedded credentials, and generic secret assignments. Matched secrets are **redacted** before display or export.
2. **Risky code patterns** — `eval`/`exec`, `new Function`, `subprocess(..., shell=True)`, `os.system`, unsafe `yaml.load`/`pickle`, disabled TLS verification, SQL string interpolation, weak hashing (MD5/SHA-1), DOM XSS sinks, wildcard CORS, `DEBUG = True`, `chmod 777`, `pull_request_target`, `0.0.0.0` binds.
3. **Repository hygiene** — committed `.env` files, private keys/certificates, credential JSONs, `.tfstate`, DB dumps, missing `.gitignore`, missing JS lockfiles, and missing `SECURITY.md` on public repos.
4. **Dependency vulnerabilities** — parses `package.json`, `package-lock.json`, `requirements.txt`, `go.mod`, and `Cargo.lock`, queries [OSV.dev](https://osv.dev) in batches (with offline fallback heuristics), and flags unpinned wildcard specs.

## Run

```powershell
cd C:\Users\abamb\.gemini\antigravity\scratch\repo-security-guard
python server.py
```

Open `http://127.0.0.1:8765` in your browser. Click **Load sample report** to preview the UI without a token, or enter a GitHub Personal Access Token to scan your real owned repos.

## Recommended GitHub Token Scope

- **Fine-grained PAT:** Repository access = *All repositories* (or selected), Permissions → **Contents: Read-only** and **Metadata: Read-only**.
- **Classic PAT:** `public_repo` (public only) or `repo` (public + private).

## Security Design

- Binds strictly to `127.0.0.1` (configurable via `PORT` env var).
- Personal Access Token is held strictly in memory for the scan thread, never written to disk, never logged, and cleared from the DOM input after submission.
- CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and same-origin POST validation are enforced.
- All dynamic UI rendering uses `textContent` / safe DOM nodes (no `innerHTML`).
- Exported CSV cells neutralize formula injection (`=`, `+`, `-`, `@`).

## Tests

```powershell
python -m unittest test_scanner.py -v
```
