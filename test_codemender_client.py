"""Unit tests for the CodeMender MCP Streamable HTTP client."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import codemender_client


class _FakeCodeMenderHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/healthz":
            body = json.dumps({
                "status": "healthy",
                "service": "codemender-mcp-server",
                "project": "demo-proj",
                "dataset": "codemender",
                "table": "findings",
                "runner_configured": True,
                "github_token_configured": True,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/mcp":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != "Bearer test-secret":
            self.send_response(401)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        name = req["params"]["name"]
        if name == "cm_find":
            payload = {"job_id": "job-123", "status": "RUNNING"}
            ctype = "application/json"
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": payload}}).encode("utf-8")
        elif name == "cm_list_findings":
            # Return SSE-framed MCP response to test SSE parser too
            inner = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": json.dumps({
                            "findings": [{
                                "finding_id": "CM-0001",
                                "repo": "https://github.com/avnit/Lab07-codemender-deploy-02.git",
                                "rule_id": "SQLI-001",
                                "cwe_id": "CWE-89",
                                "severity": "CRITICAL",
                                "file_path": "app/db.py",
                                "start_line": 42,
                                "status": "VERIFIED",
                                "message": "SQL injection in query builder",
                            }]
                        }),
                    }]
                },
            })
            ctype = "text/event-stream"
            body = f"event: message\ndata: {inner}\n\n".encode("utf-8")
        else:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"ok": True}}}).encode("utf-8")
            ctype = "application/json"

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestCodeMenderClient(unittest.TestCase):
    def test_normalize_base_url(self):
        self.assertEqual(
            codemender_client.normalize_base_url("https://codemender-mcp.run.app/mcp/"),
            "https://codemender-mcp.run.app",
        )
        self.assertEqual(
            codemender_client.normalize_base_url("http://localhost:8080/healthz"),
            "http://localhost:8080",
        )
        with self.assertRaises(codemender_client.CodeMenderError):
            codemender_client.normalize_base_url("file:///etc/passwd")

    def test_normalize_finding_and_score(self):
        f1 = codemender_client.normalize_finding({
            "finding_id": "CM-1",
            "repo": "https://github.com/avnit/Lab07-codemender-deploy-02.git",
            "rule_id": "CM-SQLI",
            "severity": "CRITICAL",
            "file_path": "app/db.py",
            "start_line": 12,
            "status": "VERIFIED",
            "message": "Unsanitized SQL query",
        })
        f2 = codemender_client.normalize_finding({
            "finding_id": "CM-2",
            "repo": "avnit/Lab07-codemender-deploy-02",
            "severity": "HIGH",
            "status": "FALSE_POSITIVE",
        })
        self.assertEqual(f1["repo"], "avnit/Lab07-codemender-deploy-02")
        self.assertEqual(f1["severity"], "critical")
        self.assertIn("#L12", f1["url"])
        counts, score = codemender_client.summarize_codemender_repo([f1, f2])
        self.assertEqual(counts["total"], 2)
        # Only active critical (-25) counts; FALSE_POSITIVE excluded
        self.assertEqual(score, 75)

    def test_round_trip_with_fake_mcp_server(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeCodeMenderHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}"
            health = codemender_client.health_check(url, auth_token="test-secret")
            self.assertEqual(health["status"], "healthy")
            self.assertEqual(health["project"], "demo-proj")

            job = codemender_client.cm_find(url, "avnit/Lab07-codemender-deploy-02", auth_token="test-secret")
            self.assertEqual(job["job_id"], "job-123")

            rows = codemender_client.cm_list_findings(url, scan_job_id="job-123", auth_token="test-secret")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["finding_id"], "CM-0001")

            with self.assertRaises(codemender_client.CodeMenderError):
                codemender_client.cm_find(url, "avnit/repo", auth_token="wrong")
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
