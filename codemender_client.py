"""Pure-stdlib Streamable HTTP client for the CodeMender MCP server."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import scanner


class CodeMenderError(RuntimeError):
    """Raised when a CodeMender MCP request fails."""


def normalize_base_url(raw_url: str) -> str:
    url = str(raw_url or "").strip().rstrip("/")
    if not url:
        raise CodeMenderError("Enter your CodeMender MCP server URL (e.g. https://codemender-mcp-...run.app).")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CodeMenderError("CodeMender MCP URL must start with http:// or https://.")
    path = parsed.path.rstrip("/")
    for suffix in ("/mcp", "/sse", "/healthz"):
        if path.endswith(suffix):
            path = path[: -len(suffix)].rstrip("/")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


def _auth_headers(auth_token: str = "", accept: str = "application/json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": "repo-security-guard/1.0",
    }
    tok = str(auth_token or "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def health_check(raw_url: str, auth_token: str = "", timeout: int = 12) -> dict[str, Any]:
    base = normalize_base_url(raw_url)
    req = urllib.request.Request(
        f"{base}/healthz",
        headers=_auth_headers(auth_token, "application/json"),
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CodeMenderError(
                f"CodeMender server rejected the request (HTTP {exc.code}). Check CM_MCP_AUTH_TOKEN or IAM access."
            ) from exc
        raise CodeMenderError(f"CodeMender /healthz returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CodeMenderError(f"Could not reach CodeMender MCP server at {base}.") from exc
    except json.JSONDecodeError as exc:
        raise CodeMenderError("CodeMender /healthz did not return valid JSON.") from exc
    if not isinstance(data, dict):
        raise CodeMenderError("Unexpected response from CodeMender /healthz.")
    data["base_url"] = base
    return data


def _extract_mcp_payload(raw_bytes: bytes, content_type: str) -> dict[str, Any]:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise CodeMenderError("Empty response from CodeMender MCP server.")

    if "text/event-stream" in content_type.lower() or text.startswith(("event:", "data:")):
        last_data = ""
        for line in text.splitlines():
            if line.startswith("data:"):
                chunk = line[5:].strip()
                if chunk and chunk != "[DONE]":
                    last_data = chunk
        if not last_data:
            raise CodeMenderError("No JSON payload found in MCP SSE response.")
        text = last_data

    try:
        envelope = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CodeMenderError("CodeMender MCP returned non-JSON data.") from exc

    if not isinstance(envelope, dict):
        raise CodeMenderError("Unexpected MCP JSON-RPC envelope.")
    if "error" in envelope and envelope["error"]:
        err = envelope["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise CodeMenderError(f"CodeMender MCP error: {msg}")

    result = envelope.get("result")
    if not isinstance(result, dict):
        raise CodeMenderError("Missing result object in CodeMender MCP response.")

    if result.get("isError"):
        content = result.get("content") or []
        msg = ""
        if content and isinstance(content[0], dict):
            msg = str(content[0].get("text") or "")
        raise CodeMenderError(f"CodeMender tool error: {msg or 'unknown error'}")

    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured.get("result", structured) if isinstance(structured.get("result"), dict) else structured

    content = result.get("content") or []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            txt = str(item.get("text") or "").strip()
            if not txt:
                continue
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, dict):
                    return parsed
                return {"data": parsed}
            except json.JSONDecodeError:
                return {"text": txt}
    return {}


def call_tool(
    raw_url: str,
    tool_name: str,
    arguments: dict[str, Any],
    auth_token: str = "",
    timeout: int = 30,
) -> dict[str, Any]:
    base = normalize_base_url(raw_url)
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        },
    }
    headers = _auth_headers(auth_token, "application/json, text/event-stream")
    headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        f"{base}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ctype = resp.headers.get("Content-Type", "")
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CodeMenderError(
                f"CodeMender MCP denied access (HTTP {exc.code}). Check CM_MCP_AUTH_TOKEN or Cloud Run IAM."
            ) from exc
        raise CodeMenderError(f"CodeMender MCP call {tool_name} failed (HTTP {exc.code}).") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CodeMenderError(f"Could not reach CodeMender MCP at {base}/mcp.") from exc

    data = _extract_mcp_payload(raw, ctype)
    if isinstance(data, dict) and data.get("error"):
        raise CodeMenderError(str(data["error"]))
    return data


def cm_find(base_url: str, repo: str, ref: str = "", wait_seconds: int = 0, auth_token: str = "") -> dict[str, Any]:
    args: dict[str, Any] = {"repo": repo}
    if ref:
        args["ref"] = ref
    if wait_seconds:
        args["wait_seconds"] = wait_seconds
    return call_tool(base_url, "cm_find", args, auth_token=auth_token, timeout=max(30, wait_seconds + 15))


def cm_job_status(base_url: str, job_id: str, wait_seconds: int = 0, auth_token: str = "") -> dict[str, Any]:
    args: dict[str, Any] = {"job_id": job_id}
    if wait_seconds:
        args["wait_seconds"] = wait_seconds
    return call_tool(base_url, "cm_job_status", args, auth_token=auth_token, timeout=max(30, wait_seconds + 15))


def cm_list_findings(
    base_url: str,
    repo: str = "",
    status: str = "",
    scan_job_id: str = "",
    limit: int = 100,
    auth_token: str = "",
) -> list[dict[str, Any]]:
    args: dict[str, Any] = {"limit": max(1, min(200, int(limit)))}
    if repo:
        args["repo"] = repo
    if status:
        args["status"] = status
    if scan_job_id:
        args["scan_job_id"] = scan_job_id
    res = call_tool(base_url, "cm_list_findings", args, auth_token=auth_token, timeout=30)
    rows = res.get("findings")
    return rows if isinstance(rows, list) else []


def cm_get_finding(base_url: str, finding_id: str, include_sarif: bool = False, auth_token: str = "") -> dict[str, Any]:
    return call_tool(
        base_url,
        "cm_get_finding",
        {"finding_id": finding_id, "include_sarif": include_sarif},
        auth_token=auth_token,
        timeout=30,
    )


def cm_validate(base_url: str, finding_id: str, wait_seconds: int = 0, auth_token: str = "") -> dict[str, Any]:
    args: dict[str, Any] = {"finding_id": finding_id}
    if wait_seconds:
        args["wait_seconds"] = wait_seconds
    return call_tool(base_url, "cm_validate", args, auth_token=auth_token, timeout=30)


def cm_fix(
    base_url: str,
    finding_id: str,
    patch_mode: str = "pr",
    wait_seconds: int = 0,
    auth_token: str = "",
) -> dict[str, Any]:
    mode = patch_mode if patch_mode in ("pr", "branch", "none") else "pr"
    args: dict[str, Any] = {"finding_id": finding_id, "patch_mode": mode}
    if wait_seconds:
        args["wait_seconds"] = wait_seconds
    return call_tool(base_url, "cm_fix", args, auth_token=auth_token, timeout=30)


def _normalize_repo_name(raw: str) -> str:
    s = str(raw or "").strip().removesuffix(".git")
    m = re.match(r"^(?:https?://github\.com/|git@github\.com:)([^/]+/[^/]+)", s, re.I)
    if m:
        return m.group(1)
    return s


def _normalize_severity(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "high", "medium", "low", "info"):
        return s
    if s == "error":
        return "high"
    if s == "warning":
        return "medium"
    if s in ("note", "none"):
        return "low"
    return "medium"


def normalize_finding(
    row: dict[str, Any],
    repo_fallback: str = "",
    visibility: str = "unknown",
    branch_fallback: str = "main",
) -> dict[str, Any]:
    finding_id = str(
        row.get("finding_id") or row.get("issue_id") or row.get("wiz_issue_id") or row.get("id") or ""
    )
    repo = _normalize_repo_name(row.get("repo") or row.get("repository") or repo_fallback)
    file_path = str(row.get("file_path") or row.get("file") or "(unknown)")
    line_raw = row.get("start_line") if row.get("start_line") is not None else row.get("line_number")
    try:
        line = int(line_raw) if line_raw is not None else None
    except (ValueError, TypeError):
        line = None

    rule_id = str(row.get("rule_id") or row.get("cwe_id") or row.get("vulnerability_type") or "CM-FINDING")
    title = str(row.get("title") or row.get("vulnerability_type") or row.get("rule_id") or "CodeMender finding")
    message = str(row.get("message") or row.get("description") or "").strip()
    severity = _normalize_severity(row.get("severity") or row.get("sarif_level") or "medium")
    status = str(row.get("status") or "OPEN").upper()
    ref = str(row.get("ref") or branch_fallback or "main")
    pr_url = str(row.get("pr_url") or "")
    patch = str(row.get("patch") or "")
    cwe_id = str(row.get("cwe_id") or "")

    # Build GitHub blob URL if repo looks like owner/repo
    url = ""
    if pr_url:
        url = pr_url
    elif "/" in repo and file_path != "(unknown)":
        anchor = f"#L{line}" if line else ""
        url = f"https://github.com/{repo}/blob/{urllib.parse.quote(ref)}/{file_path.lstrip('/')}{anchor}"

    recommendation = (
        "Run CodeMender Validate to verify exploitability, then click Generate Fix PR (cm_fix) to synthesize a patched diff."
    )
    if status in ("FIXED", "PATCHED"):
        recommendation = "This finding is marked fixed/patched. Review the pull request and confirm tests pass."
    elif status == "FALSE_POSITIVE":
        recommendation = "CodeMender verification refuted exploitability (FALSE_POSITIVE)."
    elif status == "VERIFIED":
        recommendation = "Exploitability confirmed by CodeMender sandbox verification! Click Generate Fix PR (cm_fix) to remediate."

    snippet = message or patch or f"CodeMender rule {rule_id} ({status})"
    if len(snippet) > 400 and not patch:
        snippet = snippet[:397] + "..."

    return {
        "repo": repo or repo_fallback or "unknown",
        "visibility": visibility,
        "category": "codemender",
        "severity": severity,
        "rule_id": rule_id,
        "title": title,
        "file": file_path,
        "line": line,
        "snippet": snippet,
        "recommendation": recommendation,
        "url": url,
        "engine": "codemender",
        "finding_id": finding_id,
        "status": status,
        "verify_status": str(row.get("verify_status") or ""),
        "fix_status": str(row.get("fix_status") or ""),
        "cwe_id": cwe_id,
        "patch": patch,
        "pr_url": pr_url,
    }


def summarize_codemender_repo(findings: list[dict[str, Any]]) -> tuple[dict[str, int], int]:
    """Ignore FALSE_POSITIVE/FIXED/PATCHED when computing active risk score."""
    active = [
        scanner.Finding(
            repo=f["repo"],
            visibility=f["visibility"],
            category=f["category"],
            severity=f["severity"],
            rule_id=f["rule_id"],
            title=f["title"],
            file=f["file"],
            line=f["line"],
            snippet=f["snippet"],
            recommendation=f["recommendation"],
            url=f["url"],
        )
        for f in findings
        if str(f.get("status", "OPEN")).upper() not in ("FALSE_POSITIVE", "FIXED", "PATCHED")
    ]
    all_objs = [
        scanner.Finding(
            repo=f["repo"],
            visibility=f["visibility"],
            category=f["category"],
            severity=f["severity"],
            rule_id=f["rule_id"],
            title=f["title"],
            file=f["file"],
            line=f["line"],
            snippet=f["snippet"],
            recommendation=f["recommendation"],
            url=f["url"],
        )
        for f in findings
    ]
    return scanner.summarize_findings(all_objs), scanner.compute_score(active)
