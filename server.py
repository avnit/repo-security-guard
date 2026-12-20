"""Localhost-only web server for Repo Security Guard (Python 3.12 stdlib)."""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import scanner

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
GITHUB_API_BASE = "https://api.github.com"

JOBS_LOCK = threading.Lock()
JOBS: dict[str, dict[str, Any]] = {}


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _github_get(
    url: str,
    token: str,
    timeout: int = 15,
) -> tuple[Any, dict[str, str]]:
    if not url.startswith(GITHUB_API_BASE + "/"):
        raise ValueError("Blocked non-GitHub API URL.")
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "repo-security-guard/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        headers = {k.lower(): v for k, v in resp.headers.items()}
        data = json.loads(raw.decode("utf-8")) if raw else None
        return data, headers


def _parse_next_link(link_header: str) -> str | None:
    if not link_header:
        return None
    for part in link_header.split(","):
        sections = part.split(";")
        if len(sections) >= 2 and 'rel="next"' in sections[1]:
            candidate = sections[0].strip().strip("<>")
            if candidate.startswith(GITHUB_API_BASE + "/"):
                return candidate
    return None


def _update_job(job_id: str, **updates: Any) -> None:
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id].update(updates)


def _append_warning(job_id: str, message: str) -> None:
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id]["warnings"].append(message)


def _is_cancelled(job_id: str) -> bool:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        return bool(job and job.get("cancel_requested"))


def _fetch_blob_text(owner: str, repo: str, sha: str, token: str, max_bytes: int = 262_144) -> str | None:
    data, _ = _github_get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/blobs/{sha}", token)
    if not isinstance(data, dict):
        return None
    size = int(data.get("size") or 0)
    if size > max_bytes:
        return None
    encoded = data.get("content") or ""
    if data.get("encoding") == "base64":
        raw = base64.b64decode(encoded)
        if scanner.is_binary(raw):
            return None
        return raw.decode("utf-8", errors="replace")
    return str(encoded)


def _run_scan_job(job_id: str, token: str, config: dict[str, Any]) -> None:
    checks = config.get("checks") or {}
    check_secrets = bool(checks.get("secrets", True))
    check_patterns = bool(checks.get("patterns", True))
    check_hygiene = bool(checks.get("hygiene", True))
    check_deps = bool(checks.get("dependencies", True))
    include_private = bool(config.get("include_private", True))
    include_forks = bool(config.get("include_forks", False))
    include_archived = bool(config.get("include_archived", False))
    max_repos = max(1, min(200, int(config.get("max_repos", 50))))
    max_files = max(10, min(250, int(config.get("max_files_per_repo", 80))))
    repo_filter = str(config.get("repo_filter") or "").strip().lower()

    try:
        user, headers = _github_get(f"{GITHUB_API_BASE}/user", token)
        login = user.get("login", "unknown")
        rate_remaining = headers.get("x-ratelimit-remaining")
        _update_job(
            job_id,
            phase="Listing owned repositories",
            account=login,
            rate_remaining=int(rate_remaining) if rate_remaining and rate_remaining.isdigit() else None,
        )

        # Gather owned repos (paginated)
        repos: list[dict[str, Any]] = []
        next_url: str | None = f"{GITHUB_API_BASE}/user/repos?affiliation=owner&sort=updated&per_page=100"
        while next_url and len(repos) < max_repos * 2:
            if _is_cancelled(job_id):
                _update_job(job_id, status="cancelled", phase="Scan cancelled", finished_at=_utc_now())
                return
            page, pheaders = _github_get(next_url, token)
            rem = pheaders.get("x-ratelimit-remaining")
            if rem and rem.isdigit():
                _update_job(job_id, rate_remaining=int(rem))
            for r in page or []:
                if not include_private and r.get("private"):
                    continue
                if not include_forks and r.get("fork"):
                    continue
                if not include_archived and r.get("archived"):
                    continue
                if repo_filter and repo_filter not in str(r.get("name", "")).lower():
                    continue
                repos.append(r)
                if len(repos) >= max_repos:
                    break
            if len(repos) >= max_repos:
                break
            next_url = _parse_next_link(pheaders.get("link", ""))

        _update_job(
            job_id,
            total_repos=len(repos),
            completed_repos=0,
            phase=f"Scanning {len(repos)} repositories" if repos else "No matching repositories found",
        )

        all_findings: list[dict[str, Any]] = []
        repo_summaries: list[dict[str, Any]] = []
        osv_offline_warned = False

        for idx, r in enumerate(repos, start=1):
            if _is_cancelled(job_id):
                _update_job(
                    job_id,
                    status="cancelled",
                    phase="Scan cancelled",
                    finished_at=_utc_now(),
                    result={
                        "account": login,
                        "is_demo": False,
                        "generated_at": _utc_now(),
                        "checks": checks,
                        "repos": repo_summaries,
                        "findings": all_findings,
                        "summary": scanner.summarize_findings(
                            [scanner.Finding(**f) for f in all_findings]
                        ),
                    },
                )
                return

            full_name = r["full_name"]
            owner = r["owner"]["login"]
            name = r["name"]
            default_branch = r.get("default_branch") or "main"
            visibility = "private" if r.get("private") else "public"
            html_url = r.get("html_url", "")
            web_base = f"{html_url}/blob/{urllib.parse.quote(default_branch)}" if html_url else ""

            _update_job(job_id, current_repo=full_name, phase=f"Scanning {full_name} ({idx}/{len(repos)})")

            repo_findings: list[scanner.Finding] = []
            files_scanned = 0
            repo_status = "scanned"
            repo_note = ""

            try:
                tree_data, theaders = _github_get(
                    f"{GITHUB_API_BASE}/repos/{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}/git/trees/{urllib.parse.quote(default_branch)}?recursive=1",
                    token,
                )
                rem = theaders.get("x-ratelimit-remaining")
                if rem and rem.isdigit():
                    _update_job(job_id, rate_remaining=int(rem))

                tree = (tree_data or {}).get("tree") or []
                if tree_data and tree_data.get("truncated"):
                    repo_note = "Large repo tree truncated by GitHub API."
                    _append_warning(job_id, f"{full_name}: Git tree was truncated; only returned paths were scanned.")

                blobs = [item for item in tree if item.get("type") == "blob" and item.get("path") and item.get("sha")]
                all_paths = [b["path"] for b in blobs]

                if check_hygiene:
                    has_security = any(p.lower() in ("security.md", ".github/security.md", "docs/security.md") for p in all_paths)
                    repo_findings.extend(
                        scanner.scan_hygiene(
                            full_name, visibility, all_paths,
                            {"has_security_policy": has_security},
                            web_base,
                        )
                    )

                candidates = [b for b in blobs if scanner.should_scan_path(b["path"])]
                candidates.sort(key=lambda b: (scanner.file_priority(b["path"]), b["path"]))
                to_fetch = candidates[:max_files]
                if len(candidates) > max_files:
                    extra = f"Scanned top {max_files} of {len(candidates)} candidate files."
                    repo_note = f"{repo_note} {extra}".strip()

                def _worker(blob: dict[str, Any]) -> tuple[str, str | None]:
                    path = blob["path"]
                    if int(blob.get("size") or 0) > 262_144:
                        return path, None
                    return path, _fetch_blob_text(owner, name, blob["sha"], token)

                if check_secrets or check_patterns or check_deps:
                    with ThreadPoolExecutor(max_workers=6) as pool:
                        futs = [pool.submit(_worker, b) for b in to_fetch]
                        for fut in as_completed(futs):
                            if _is_cancelled(job_id):
                                break
                            try:
                                path, text = fut.result()
                            except urllib.error.HTTPError as exc:
                                if exc.code == 403:
                                    _append_warning(job_id, f"{full_name}: Hit GitHub API rate limit while fetching files.")
                                    break
                                continue
                            except Exception:
                                continue
                            if text is None:
                                continue
                            files_scanned += 1
                            if check_secrets or check_patterns:
                                repo_findings.extend(
                                    scanner.scan_content(
                                        full_name, visibility, path, text, web_base,
                                        check_secrets=check_secrets,
                                        check_patterns=check_patterns,
                                    )
                                )
                            if check_deps and os.path.basename(path).lower() in (
                                "package.json", "package-lock.json", "requirements.txt", "go.mod", "cargo.lock"
                            ):
                                dep_findings, osv_ok = scanner.scan_dependencies(
                                    full_name, visibility, path, text, web_base, use_osv=True
                                )
                                repo_findings.extend(dep_findings)
                                if not osv_ok and not osv_offline_warned:
                                    osv_offline_warned = True
                                    _append_warning(
                                        job_id,
                                        "OSV.dev CVE lookup was unreachable; ran offline dependency checks only.",
                                    )

            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    repo_status = "empty"
                    repo_note = "Empty repository (no commits yet)."
                elif exc.code == 404:
                    repo_status = "skipped"
                    repo_note = "Default branch not found or inaccessible."
                elif exc.code == 403:
                    repo_status = "rate_limited"
                    repo_note = "GitHub API rate limit reached."
                    _append_warning(job_id, f"{full_name}: Skipped due to GitHub API rate limit (403).")
                else:
                    repo_status = "error"
                    repo_note = f"GitHub API returned HTTP {exc.code}."
                    _append_warning(job_id, f"{full_name}: HTTP {exc.code} while reading repository.")
            except Exception as exc:
                repo_status = "error"
                repo_note = "Could not inspect repository tree."
                _append_warning(job_id, f"{full_name}: {type(exc).__name__}")

            repo_findings.sort(key=lambda f: (scanner.SEVERITY_ORDER.get(f.severity, 9), f.file, f.line or 0))
            counts = scanner.summarize_findings(repo_findings)
            score = scanner.compute_score(repo_findings)

            repo_summaries.append({
                "name": name,
                "full_name": full_name,
                "visibility": visibility,
                "default_branch": default_branch,
                "language": r.get("language") or "—",
                "updated_at": r.get("pushed_at") or r.get("updated_at") or "",
                "url": html_url,
                "status": repo_status,
                "note": repo_note,
                "files_scanned": files_scanned,
                "score": score,
                "counts": counts,
            })
            all_findings.extend(f.to_dict() for f in repo_findings)

            _update_job(
                job_id,
                completed_repos=idx,
                findings_count=len(all_findings),
                live_summary=scanner.summarize_findings([scanner.Finding(**f) for f in all_findings]),
            )

        all_findings.sort(key=lambda f: (scanner.SEVERITY_ORDER.get(f["severity"], 9), f["repo"], f["file"], f["line"] or 0))
        repo_summaries.sort(key=lambda x: (x["score"], -x["counts"]["total"], x["full_name"].lower()))
        summary = scanner.summarize_findings([scanner.Finding(**f) for f in all_findings])
        avg_score = round(sum(r["score"] for r in repo_summaries) / len(repo_summaries)) if repo_summaries else 100

        _update_job(
            job_id,
            status="completed",
            phase="Scan complete",
            current_repo="",
            finished_at=_utc_now(),
            result={
                "account": login,
                "is_demo": False,
                "generated_at": _utc_now(),
                "checks": checks,
                "average_score": avg_score,
                "repos": repo_summaries,
                "findings": all_findings,
                "summary": summary,
            },
        )

    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            msg = "GitHub rejected the Personal Access Token (401). Check that the token is valid and not expired."
        elif exc.code == 403:
            msg = "GitHub denied access or hit rate limit (403). Verify token permissions (repo / Contents: Read-only) or wait for rate limit reset."
        else:
            msg = f"GitHub API request failed (HTTP {exc.code})."
        _update_job(job_id, status="failed", phase="Scan failed", error=msg, finished_at=_utc_now())
    except (urllib.error.URLError, TimeoutError, OSError):
        _update_job(
            job_id,
            status="failed",
            phase="Scan failed",
            error="Could not reach api.github.com. Check your internet connection or proxy settings and try again.",
            finished_at=_utc_now(),
        )
    except Exception as exc:
        _update_job(
            job_id,
            status="failed",
            phase="Scan failed",
            error=f"Unexpected scanner error ({type(exc).__name__}).",
            finished_at=_utc_now(),
        )


def _build_demo_result() -> dict[str, Any]:
    findings = [
        {
            "repo": "octo-dev/payments-api",
            "visibility": "public",
            "category": "secrets",
            "severity": "critical",
            "rule_id": "SEC-006",
            "title": "Stripe secret or restricted key",
            "file": "src/config/billing.ts",
            "line": 14,
            "snippet": 'export const stripeKey = "sk_l****9f2a";',
            "recommendation": "Roll this live Stripe key immediately in the Stripe Dashboard and never commit live payment credentials.",
            "url": "https://github.com/octo-dev/payments-api/blob/main/src/config/billing.ts#L14",
        },
        {
            "repo": "octo-dev/payments-api",
            "visibility": "public",
            "category": "hygiene",
            "severity": "critical",
            "rule_id": "HYG-001",
            "title": "Environment file (.env) committed (public repo!)",
            "file": ".env",
            "line": None,
            "snippet": "Sensitive file tracked in git on public repository.",
            "recommendation": "Remove .env from git, purge history with git-filter-repo, add to .gitignore, and rotate every secret inside.",
            "url": "https://github.com/octo-dev/payments-api/blob/main/.env",
        },
        {
            "repo": "octo-dev/payments-api",
            "visibility": "public",
            "category": "patterns",
            "severity": "high",
            "rule_id": "PAT-008",
            "title": "SQL query built via string interpolation",
            "file": "src/db/invoices.ts",
            "line": 61,
            "snippet": "const rows = await db.query(`SELECT * FROM invoices WHERE id = ${req.params.id}`);",
            "recommendation": "Use parameterized queries / prepared statements ($1, ?) instead of interpolating user input into SQL.",
            "url": "https://github.com/octo-dev/payments-api/blob/main/src/db/invoices.ts#L61",
        },
        {
            "repo": "octo-dev/ml-pipeline",
            "visibility": "private",
            "category": "patterns",
            "severity": "high",
            "rule_id": "PAT-003",
            "title": "Python subprocess with shell=True",
            "file": "scripts/preprocess.py",
            "line": 42,
            "snippet": "subprocess.run(f'ffmpeg -i {input_path} out.wav', shell=True)",
            "recommendation": "Pass command arguments as a list with shell=False to prevent OS command injection.",
            "url": "https://github.com/octo-dev/ml-pipeline/blob/main/scripts/preprocess.py#L42",
        },
        {
            "repo": "octo-dev/ml-pipeline",
            "visibility": "private",
            "category": "dependencies",
            "severity": "high",
            "rule_id": "DEP-OSV",
            "title": "Known vulnerability in pyyaml@5.3.1 (PyPI)",
            "file": "requirements.txt",
            "line": None,
            "snippet": "1 advisory from OSV.dev: PYSEC-2021-142",
            "recommendation": "Upgrade pyyaml to >=6.0.1 and pin the updated version in requirements.txt.",
            "url": "https://osv.dev/vulnerability/PYSEC-2021-142",
        },
        {
            "repo": "octo-dev/web-portal",
            "visibility": "public",
            "category": "patterns",
            "severity": "medium",
            "rule_id": "PAT-011",
            "title": "Permissive wildcard CORS policy",
            "file": "server/cors.js",
            "line": 9,
            "snippet": "app.use(cors());",
            "recommendation": "Restrict CORS allowed origins to explicit trusted domains, especially when credentials are accepted.",
            "url": "https://github.com/octo-dev/web-portal/blob/main/server/cors.js#L9",
        },
        {
            "repo": "octo-dev/web-portal",
            "visibility": "public",
            "category": "hygiene",
            "severity": "low",
            "rule_id": "HYG-011",
            "title": "Missing Node.js lockfile",
            "file": "package.json",
            "line": None,
            "snippet": "package.json found without package-lock.json, yarn.lock, pnpm-lock.yaml, or bun.lock.",
            "recommendation": "Commit a lockfile for reproducible installs and reliable supply-chain auditing.",
            "url": "https://github.com/octo-dev/web-portal/blob/main/package.json",
        },
    ]

    by_repo: dict[str, list[scanner.Finding]] = {}
    for f in findings:
        by_repo.setdefault(f["repo"], []).append(scanner.Finding(**f))

    repos_raw = [
        ("payments-api", "octo-dev/payments-api", "public", "main", "TypeScript", "2026-12-18T11:20:00Z", 48, "scanned", ""),
        ("ml-pipeline", "octo-dev/ml-pipeline", "private", "main", "Python", "2026-12-15T08:05:00Z", 31, "scanned", ""),
        ("web-portal", "octo-dev/web-portal", "public", "main", "JavaScript", "2026-12-10T16:40:00Z", 27, "scanned", ""),
        ("dotfiles", "octo-dev/dotfiles", "private", "main", "Shell", "2026-11-29T19:00:00Z", 12, "scanned", ""),
    ]
    repos = []
    for name, full_name, vis, branch, lang, updated, fcount, status, note in repos_raw:
        rf = by_repo.get(full_name, [])
        repos.append({
            "name": name,
            "full_name": full_name,
            "visibility": vis,
            "default_branch": branch,
            "language": lang,
            "updated_at": updated,
            "url": f"https://github.com/{full_name}",
            "status": status,
            "note": note,
            "files_scanned": fcount,
            "score": scanner.compute_score(rf),
            "counts": scanner.summarize_findings(rf),
        })
    repos.sort(key=lambda x: (x["score"], -x["counts"]["total"]))
    summary = scanner.summarize_findings([scanner.Finding(**f) for f in findings])
    avg_score = round(sum(r["score"] for r in repos) / len(repos))
    return {
        "account": "octo-dev (sample)",
        "is_demo": True,
        "generated_at": _utc_now(),
        "checks": {"secrets": True, "patterns": True, "hygiene": True, "dependencies": True},
        "average_score": avg_score,
        "repos": repos,
        "findings": findings,
        "summary": summary,
    }


class SecurityGuardHandler(BaseHTTPRequestHandler):
    server_version = "RepoSecurityGuard/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Never log request bodies or tokens; keep stdout minimal.
        pass

    def _add_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        )

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _check_same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urllib.parse.urlparse(origin)
        return parsed.hostname in ("127.0.0.1", "localhost", "::1")

    def _read_json(self, max_bytes: int = 32_768) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > max_bytes:
            raise ValueError("Invalid request body length.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        return data

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if route == "/api/health":
            self._send_json(200, {"ok": True, "version": "1.0.0"})
            return

        if route == "/api/scan/status":
            job_id = (qs.get("job_id") or [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if not job:
                    self._send_json(404, {"error": "Scan job not found."})
                    return
                snapshot = {
                    k: v for k, v in job.items()
                    if k not in ("result", "cancel_requested")
                }
            self._send_json(200, snapshot)
            return

        if route == "/api/scan/result":
            job_id = (qs.get("job_id") or [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if not job:
                    self._send_json(404, {"error": "Scan job not found."})
                    return
                if job.get("status") not in ("completed", "cancelled") or not job.get("result"):
                    self._send_json(409, {"error": "Scan results are not ready yet."})
                    return
                result = job["result"]
                warnings = list(job.get("warnings") or [])
            self._send_json(200, {"result": result, "warnings": warnings})
            return

        # Serve static files
        rel = "index.html" if route == "/" else route.lstrip("/")
        if ".." in rel or rel.startswith("/"):
            self._send_json(403, {"error": "Forbidden."})
            return
        full_path = os.path.normpath(os.path.join(STATIC_DIR, rel))
        if not full_path.startswith(os.path.normpath(STATIC_DIR)) or not os.path.isfile(full_path):
            self._send_json(404, {"error": "Not found."})
            return
        ctype, _ = mimetypes.guess_type(full_path)
        with open(full_path, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self._add_security_headers()
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        if not self._check_same_origin():
            self._send_json(403, {"error": "Cross-origin requests are blocked."})
            return
        route = urllib.parse.urlparse(self.path).path

        if route == "/api/demo":
            self._send_json(200, {"result": _build_demo_result(), "warnings": []})
            return

        if route == "/api/scan/cancel":
            try:
                body = self._read_json()
                job_id = str(body.get("job_id") or "")
            except Exception:
                self._send_json(400, {"error": "Invalid JSON payload."})
                return
            with JOBS_LOCK:
                if job_id not in JOBS:
                    self._send_json(404, {"error": "Scan job not found."})
                    return
                JOBS[job_id]["cancel_requested"] = True
            self._send_json(200, {"ok": True})
            return

        if route == "/api/scan/start":
            try:
                body = self._read_json()
            except Exception:
                self._send_json(400, {"error": "Invalid JSON payload."})
                return
            token = str(body.get("token") or "").strip()
            if len(token) < 12:
                self._send_json(400, {"error": "Please enter a valid GitHub Personal Access Token."})
                return

            job_id = secrets.token_hex(12)
            with JOBS_LOCK:
                # Keep memory tidy: drop finished jobs beyond 10
                if len(JOBS) > 10:
                    oldest = [k for k, v in JOBS.items() if v.get("status") != "running"]
                    for k in oldest[: len(JOBS) - 10]:
                        JOBS.pop(k, None)
                JOBS[job_id] = {
                    "job_id": job_id,
                    "status": "running",
                    "phase": "Authenticating with GitHub",
                    "account": "",
                    "current_repo": "",
                    "completed_repos": 0,
                    "total_repos": 0,
                    "findings_count": 0,
                    "rate_remaining": None,
                    "live_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
                    "warnings": [],
                    "error": "",
                    "started_at": _utc_now(),
                    "finished_at": "",
                    "cancel_requested": False,
                    "result": None,
                }

            worker = threading.Thread(target=_run_scan_job, args=(job_id, token, body), daemon=True)
            worker.start()
            self._send_json(202, {"job_id": job_id})
            return

        self._send_json(404, {"error": "Not found."})


def main() -> None:
    host = "127.0.0.1"
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer((host, port), SecurityGuardHandler)
    print(f"Repo Security Guard running at http://{host}:{port}")
    print("Tokens are kept in memory only during each scan and never written to disk.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()


if __name__ == "__main__":
    main()
