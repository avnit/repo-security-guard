"""Pure-stdlib security scanning engine for Git repositories."""

from __future__ import annotations

import json
import math
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}

SKIP_DIR_PREFIXES = (
    "node_modules/",
    "vendor/",
    "dist/",
    "build/",
    ".next/",
    ".nuxt/",
    "out/",
    "coverage/",
    "__pycache__/",
    ".venv/",
    "venv/",
    "target/",
    ".git/",
    "third_party/",
    "site-packages/",
)

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".tiff",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".mp3", ".wav", ".ogg", ".flac",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".pyc", ".wasm",
    ".map",
}

TEXT_CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".cs", ".fs",
    ".c", ".h", ".cpp", ".cc", ".hpp", ".swift", ".scala", ".ex", ".exs",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".sql", ".graphql", ".gql",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".env",
    ".properties", ".tf", ".tfvars", ".hcl",
    ".html", ".htm", ".vue", ".svelte", ".astro",
    ".md", ".txt", ".npmrc", ".pypirc", ".netrc", ".dockerfile",
}

SPECIAL_FILENAMES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "makefile", "procfile", "jenkinsfile", "vagrantfile",
    ".env", ".env.local", ".env.development", ".env.production", ".env.staging", ".env.test",
    ".npmrc", ".pypirc", ".netrc", ".htpasswd", ".pgpass",
    "credentials.json", "secrets.json", "config.json", "appsettings.json",
    "requirements.txt", "pyproject.toml", "package.json", "package-lock.json",
    "go.mod", "cargo.lock", "gemfile.lock", "poetry.lock", "uv.lock",
}

SAFE_ENV_EXAMPLES = (
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
)

PLACEHOLDER_WORDS = (
    "example", "sample", "placeholder", "changeme", "change_me", "your_", "your-",
    "replace_me", "replace-me", "todo", "fixme", "dummy", "fake", "mock", "test_key",
    "my_secret", "insert_", "<", ">", "xxxx", "000000", "123456", "abcdef",
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    recommendation: str
    group: int = 0
    check_placeholder: bool = True


@dataclass(frozen=True)
class CodeRule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    extensions: tuple[str, ...]
    recommendation: str
    exclude_path_re: re.Pattern[str] | None = None
    exclude_line_re: re.Pattern[str] | None = None


@dataclass
class Finding:
    repo: str
    visibility: str
    category: str  # secrets | patterns | hygiene | dependencies
    severity: str  # critical | high | medium | low | info
    rule_id: str
    title: str
    file: str
    line: int | None
    snippet: str
    recommendation: str
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "SEC-001", "Private key block committed", "critical",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
        "Remove the key from git history, rotate the key pair immediately, and load keys from a secret manager or runtime environment.",
        check_placeholder=False,
    ),
    SecretRule(
        "SEC-002", "AWS Access Key ID", "critical",
        re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
        "Revoke and rotate this AWS key in IAM immediately, move credentials to IAM roles or AWS Secrets Manager, and scrub git history.",
        group=1,
    ),
    SecretRule(
        "SEC-003", "GitHub personal/OAuth access token", "critical",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,255})\b"),
        "Revoke this token immediately in GitHub Settings → Developer settings, issue a minimal-scope replacement, and store it in an environment variable or secret store.",
        group=1,
    ),
    SecretRule(
        "SEC-004", "Google API key", "high",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "Rotate this Google API key in Google Cloud Console / AI Studio, restrict it by API/referrer/IP, and inject it via environment variable.",
        group=1,
    ),
    SecretRule(
        "SEC-005", "OpenAI / Anthropic / LLM provider API key", "critical",
        re.compile(r"\b(sk-(?:proj-|ant-api\d+-|svcacct-)?[A-Za-z0-9\-_]{32,})\b"),
        "Revoke this API key in your provider dashboard, generate a new key, and read it strictly from server-side environment variables.",
        group=1,
    ),
    SecretRule(
        "SEC-006", "Stripe secret or restricted key", "critical",
        re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"),
        "Roll this live Stripe key immediately in the Stripe Dashboard and never commit live payment credentials.",
        group=1,
    ),
    SecretRule(
        "SEC-007", "Slack token", "critical",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,80})\b"),
        "Revoke this Slack token in your Slack App settings and move it to a secure runtime secret.",
        group=1,
    ),
    SecretRule(
        "SEC-008", "Slack incoming webhook URL", "high",
        re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"),
        "Regenerate the webhook URL in Slack and store it as an encrypted secret or environment variable.",
        group=1,
    ),
    SecretRule(
        "SEC-009", "SendGrid API key", "critical",
        re.compile(r"\b(SG\.[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{30,})\b"),
        "Revoke this SendGrid key in Settings → API Keys and inject a fresh scoped key via environment variables.",
        group=1,
    ),
    SecretRule(
        "SEC-010", "npm / PyPI / Hugging Face token", "critical",
        re.compile(r"\b((?:npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9\-_]{50,}|hf_[A-Za-z0-9]{30,}))\b"),
        "Revoke this package/registry token immediately and store CI publishing tokens in repository secrets or OIDC trusted publishing.",
        group=1,
    ),
    SecretRule(
        "SEC-011", "Database URL with embedded credentials", "critical",
        re.compile(r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s/@'\"`]+:[^@\s/'\"`]{4,}@[^\s/'\"`]+)"),
        "Remove embedded credentials from the connection URI, rotate the database password, and supply DATABASE_URL via environment variables.",
        group=1,
    ),
    SecretRule(
        "SEC-012", "Hardcoded JWT token", "high",
        re.compile(r"\b(eyJ[A-Za-z0-9_\-]{12,}\.eyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,})\b"),
        "Remove hardcoded JWTs from source code; if this grants live access, revoke the signing key or session.",
        group=1,
    ),
    SecretRule(
        "SEC-013", "Twilio Account SID / API key", "high",
        re.compile(r"\b(SK[0-9a-f]{32})\b"),
        "Verify whether this is a live Twilio API key; rotate it and load from environment variables.",
        group=1,
    ),
    SecretRule(
        "SEC-014", "Discord bot/webhook token", "high",
        re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{50,})"),
        "Delete and regenerate the Discord webhook URL and keep it in server-side secrets.",
        group=1,
    ),
    SecretRule(
        "SEC-015", "Generic hardcoded secret assignment", "high",
        re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|client_?secret|access_?token|auth_?token|private_?key|db_?password|passwd|password)\b\s*[:=]\s*["']([^"'\s]{10,120})["']"""
        ),
        "Replace this hardcoded secret literal with an environment variable lookup (e.g. os.getenv or process.env) and rotate the value if real.",
        group=1,
    ),
)

TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|fixtures?|mocks?|samples?|examples?)/", re.I)

CODE_RULES: tuple[CodeRule, ...] = (
    CodeRule(
        "PAT-001", "Dynamic code execution (eval / exec)", "high",
        re.compile(r"\b(?:eval|exec)\s*\("),
        (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".php", ".rb"),
        "Avoid eval/exec on dynamic or untrusted input; use safe parsers (json.loads, ast.literal_eval) or explicit dispatch maps.",
        exclude_path_re=TEST_PATH_RE,
        exclude_line_re=re.compile(r"(?:\.exec\(|regex|re\.|RegExp|cursor\.exec|db\.exec|prepared|command\.exec|//|^\s*#)", re.I),
    ),
    CodeRule(
        "PAT-002", "JS Function constructor (code injection risk)", "high",
        re.compile(r"\bnew\s+Function\s*\("),
        (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte"),
        "Avoid constructing executable code strings with new Function(); use static logic or a sandboxed interpreter.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-003", "Python subprocess with shell=True", "high",
        re.compile(r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        (".py",),
        "Pass command arguments as a list with shell=False to prevent OS command injection.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-004", "os.system shell execution", "medium",
        re.compile(r"\bos\.system\s*\("),
        (".py",),
        "Replace os.system() with subprocess.run([...], shell=False, check=True) so arguments are not interpreted by a shell.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-005", "Unsafe YAML load", "high",
        re.compile(r"\byaml\.load\s*\((?![^)]*(?:SafeLoader|CSafeLoader|BaseLoader))"),
        (".py",),
        "Use yaml.safe_load() instead of yaml.load() to avoid arbitrary Python object deserialization.",
    ),
    CodeRule(
        "PAT-006", "Unsafe pickle deserialization", "high",
        re.compile(r"\bpickle\.(?:loads?|Unpickler)\s*\("),
        (".py",),
        "Never unpickle untrusted data; prefer JSON, MessagePack, or cryptographically signed formats.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-007", "TLS certificate verification disabled", "high",
        re.compile(r"""(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|InsecureSkipVerify\s*:\s*true)"""),
        (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rb", ".sh", ".env", ".yaml", ".yml"),
        "Re-enable TLS certificate verification; for local dev certs, configure a custom CA bundle instead of disabling checks.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-008", "SQL query built via string interpolation", "high",
        re.compile(
            r"""(?i)(?:f["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)"""
        ),
        (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".php", ".rb", ".java"),
        "Use parameterized queries / prepared statements (e.g. ?, $1, %s) instead of interpolating values into SQL strings.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-009", "Weak cryptographic hash (MD5 / SHA-1)", "medium",
        re.compile(r"""(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*["'](?:md5|sha1)["']|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["'])"""),
        (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".go", ".rb", ".php"),
        "Use SHA-256/SHA-3 for integrity checks, or Argon2id/scrypt/bcrypt for password hashing.",
    ),
    CodeRule(
        "PAT-010", "Potential DOM XSS sink (innerHTML / dangerouslySetInnerHTML / document.write)", "medium",
        re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|v-html\s*=)"),
        (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte"),
        "Prefer textContent / framework escaping. If rich HTML is required, sanitize it with DOMPurify first.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-011", "Permissive wildcard CORS policy", "medium",
        re.compile(r"""(?:Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*["']\*["']|cors\s*\(\s*\))"""),
        (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".rb", ".php", ".yaml", ".yml", ".json"),
        "Restrict CORS allowed origins to explicit trusted domains, especially when credentials or auth headers are accepted.",
    ),
    CodeRule(
        "PAT-012", "Debug mode enabled in code/config", "medium",
        re.compile(r"""(?:\bDEBUG\s*=\s*True\b|debug\s*:\s*true\b|app\.run\([^)]*debug\s*=\s*True)"""),
        (".py", ".js", ".ts", ".yaml", ".yml", ".ini", ".cfg", ".toml", ".env"),
        "Drive debug mode from an environment variable that defaults to false so stack traces and debuggers never leak in production.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-013", "Overly permissive chmod 777", "medium",
        re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b"),
        (".sh", ".bash", ".zsh", ".py", ".yaml", ".yml", ".dockerfile", ""),
        "Use least-privilege permissions (e.g. 0755 for executables/dirs, 0644 for files, 0600 for secrets).",
    ),
    CodeRule(
        "PAT-014", "GitHub Actions pull_request_target risk", "high",
        re.compile(r"\bpull_request_target\b"),
        (".yml", ".yaml"),
        "Ensure workflows triggered by pull_request_target never check out or execute untrusted PR code with write tokens or secrets.",
    ),
    CodeRule(
        "PAT-015", "Server bound to all interfaces (0.0.0.0)", "low",
        re.compile(r"""(?:host\s*[:=]\s*["']0\.0\.0\.0["']|listen\s*\(\s*\d+\s*,\s*["']0\.0\.0\.0["'])"""),
        (".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb"),
        "Confirm 0.0.0.0 binding is intentional (e.g. inside a container); for local tools, bind to 127.0.0.1.",
        exclude_path_re=TEST_PATH_RE,
    ),
    CodeRule(
        "PAT-016", "Node.js child_process shell execution", "high",
        re.compile(r"\b(?:execSync|child_process\.exec)\s*\("),
        (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
        "Use execFile/execFileSync or spawn with an argument array (shell: false) to avoid command injection.",
        exclude_path_re=TEST_PATH_RE,
    ),
)

SENSITIVE_FILE_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(r"(?:^|/)\.env(?:\.(?:local|prod|production|dev|development|staging|test))?$", re.I),
        "HYG-001", "Environment file (.env) committed", "critical",
    ),
    (
        re.compile(r"(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$", re.I),
        "HYG-002", "SSH private key file committed", "critical",
    ),
    (
        re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore)$", re.I),
        "HYG-003", "Certificate or private key file committed", "high",
    ),
    (
        re.compile(r"(?:^|/)(?:service[-_]?account.*\.json|credentials\.json|client_secret.*\.json|\.pypirc|\.npmrc|\.netrc|\.pgpass|\.htpasswd)$", re.I),
        "HYG-004", "Credential or auth config file committed", "high",
    ),
    (
        re.compile(r"\.tfstate(?:\.backup)?$", re.I),
        "HYG-005", "Terraform state file committed (often contains secrets)", "critical",
    ),
    (
        re.compile(r"\.(?:sqlite|sqlite3|db|sql\.gz|dump)$", re.I),
        "HYG-006", "Database file or dump committed", "medium",
    ),
)

# Known high-profile compromised or insecure legacy version rules as offline fallback
OFFLINE_DEP_CHECKS: tuple[tuple[str, str, str, str], ...] = (
    ("npm", "event-stream", "3.3.6", "Historically compromised malicious release (event-stream 3.3.6). Upgrade/replace immediately."),
    ("npm", "lodash", "4.17.20", "Versions below 4.17.21 have prototype pollution / command injection CVEs. Upgrade to >=4.17.21."),
    ("PyPI", "pyyaml", "5.3.1", "Versions below 5.4 have unsafe load vulnerabilities. Upgrade to >=6.0.1."),
    ("PyPI", "urllib3", "1.26.17", "Older urllib3 releases have redirect/cookie leak CVEs. Upgrade to a current patched version."),
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_placeholder(value: str) -> bool:
    low = value.lower().strip()
    if len(low) < 8:
        return True
    if any(word in low for word in PLACEHOLDER_WORDS):
        return True
    if low.startswith(("env(", "os.", "process.", "$", "{", "%")):
        return True
    if re.fullmatch(r"[a-z_]+", low) and "_" in low:
        return True
    # Repeated single character or tiny alphabet
    if len(set(value)) <= 4:
        return True
    if len(value) >= 12 and shannon_entropy(value) < 2.6:
        return True
    return False


def redact_secret(value: str) -> str:
    clean = value.strip()
    if len(clean) <= 8:
        return "****"
    if len(clean) <= 16:
        return f"{clean[:2]}****{clean[-2:]}"
    return f"{clean[:4]}****{clean[-4:]}"


def redact_line(line: str, secret: str) -> str:
    masked = redact_secret(secret)
    out = line.replace(secret, masked).strip()
    if len(out) > 160:
        out = out[:157] + "..."
    return out


def should_scan_path(path: str) -> bool:
    norm = path.replace("\\", "/").lstrip("/")
    low = norm.lower()
    if any(low.startswith(prefix) or f"/{prefix}" in low for prefix in SKIP_DIR_PREFIXES):
        return False
    if low.endswith((".min.js", ".min.css", ".bundle.js", ".chunk.js")):
        return False
    basename = os.path.basename(low)
    if basename in SPECIAL_FILENAMES:
        return True
    _, ext = os.path.splitext(basename)
    if ext in SKIP_EXTENSIONS:
        return False
    if ext in TEXT_CODE_EXTENSIONS:
        return True
    if basename.startswith(".env"):
        return True
    return False


def file_priority(path: str) -> int:
    low = path.lower()
    base = os.path.basename(low)
    if base.startswith(".env") and not low.endswith(SAFE_ENV_EXAMPLES):
        return 0
    if base in ("credentials.json", "secrets.json", "config.json", ".npmrc", ".pypirc", ".netrc"):
        return 1
    if base in ("package.json", "package-lock.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.lock"):
        return 2
    if low.startswith(".github/workflows/"):
        return 3
    if base.endswith((".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".php", ".java", ".sh", ".tf", ".yaml", ".yml", ".json")):
        return 4
    return 5


def is_binary(text: bytes) -> bool:
    return b"\x00" in text[:1024]


def scan_content(
    repo: str,
    visibility: str,
    path: str,
    content: str,
    web_base_url: str,
    check_secrets: bool = True,
    check_patterns: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    basename = os.path.basename(path)
    _, ext = os.path.splitext(basename.lower())
    if basename.lower() == "dockerfile":
        ext = ".dockerfile"
    lines = content.splitlines()
    is_lockfile = basename.lower() in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "uv.lock", "gemfile.lock")
    is_md = ext == ".md"

    seen: set[tuple[str, int]] = set()
    for line_no, line in enumerate(lines, start=1):
        if len(line) > 2000:
            continue
        blob_url = f"{web_base_url}/{path}#L{line_no}" if web_base_url else ""

        if check_secrets and not is_lockfile:
            for rule in SECRET_RULES:
                if rule.rule_id == "SEC-015" and is_md:
                    continue
                m = rule.pattern.search(line)
                if not m:
                    continue
                matched = m.group(rule.group) if rule.group else m.group(0)
                if rule.check_placeholder and is_placeholder(matched):
                    continue
                key = (rule.rule_id, line_no)
                if key in seen:
                    continue
                seen.add(key)
                sev = rule.severity
                if visibility == "public" and sev == "high":
                    sev = "critical"
                findings.append(
                    Finding(
                        repo=repo,
                        visibility=visibility,
                        category="secrets",
                        severity=sev,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        file=path,
                        line=line_no,
                        snippet=redact_line(line, matched),
                        recommendation=rule.recommendation,
                        url=blob_url,
                    )
                )

        if check_patterns and not is_lockfile and not is_md:
            for rule in CODE_RULES:
                if rule.extensions and ext not in rule.extensions:
                    continue
                if rule.exclude_path_re and rule.exclude_path_re.search(path):
                    continue
                if rule.exclude_line_re and rule.exclude_line_re.search(line):
                    continue
                if rule.rule_id == "PAT-014" and not path.lower().startswith(".github/workflows/"):
                    continue
                if not rule.pattern.search(line):
                    continue
                key = (rule.rule_id, line_no)
                if key in seen:
                    continue
                seen.add(key)
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                findings.append(
                    Finding(
                        repo=repo,
                        visibility=visibility,
                        category="patterns",
                        severity=rule.severity,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        file=path,
                        line=line_no,
                        snippet=snippet,
                        recommendation=rule.recommendation,
                        url=blob_url,
                    )
                )

    return findings


def scan_hygiene(
    repo: str,
    visibility: str,
    paths: list[str],
    repo_meta: dict[str, Any],
    web_base_url: str,
) -> list[Finding]:
    findings: list[Finding] = []
    lower_set = {p.lower() for p in paths}
    basenames = {os.path.basename(p).lower() for p in paths}

    if ".gitignore" not in basenames and len(paths) > 1:
        findings.append(
            Finding(
                repo=repo,
                visibility=visibility,
                category="hygiene",
                severity="low",
                rule_id="HYG-010",
                title="Missing .gitignore file",
                file="(repository root)",
                line=None,
                snippet="No .gitignore found; local .env, IDE, build, and credential files are easier to commit by mistake.",
                recommendation="Add a .gitignore tailored to your language/framework (include .env, *.pem, *.key, node_modules/, __pycache__/).",
                url=web_base_url.rsplit("/blob/", 1)[0] if "/blob/" in web_base_url else web_base_url,
            )
        )

    has_pkg_json = "package.json" in lower_set
    has_js_lock = any(p in lower_set for p in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"))
    if has_pkg_json and not has_js_lock:
        findings.append(
            Finding(
                repo=repo,
                visibility=visibility,
                category="hygiene",
                severity="low",
                rule_id="HYG-011",
                title="Missing Node.js lockfile",
                file="package.json",
                line=None,
                snippet="package.json found without package-lock.json, yarn.lock, pnpm-lock.yaml, or bun.lock.",
                recommendation="Commit a lockfile for reproducible installs and reliable supply-chain auditing.",
                url=f"{web_base_url}/package.json" if web_base_url else "",
            )
        )

    if repo_meta.get("has_security_policy") is False and visibility == "public":
        findings.append(
            Finding(
                repo=repo,
                visibility=visibility,
                category="hygiene",
                severity="info",
                rule_id="HYG-012",
                title="Public repository missing SECURITY.md",
                file="(repository root)",
                line=None,
                snippet="No SECURITY.md vulnerability reporting policy found.",
                recommendation="Add a brief SECURITY.md explaining how researchers can privately report vulnerabilities.",
                url=web_base_url.rsplit("/blob/", 1)[0] if "/blob/" in web_base_url else web_base_url,
            )
        )

    for p in paths:
        low = p.lower()
        if low.endswith(SAFE_ENV_EXAMPLES):
            continue
        if any(low.startswith(pref) or f"/{pref}" in low for pref in SKIP_DIR_PREFIXES):
            continue
        for pat, rule_id, title, sev in SENSITIVE_FILE_PATTERNS:
            if pat.search(p):
                effective_sev = sev
                if visibility == "public" and sev in ("high", "medium"):
                    effective_sev = "critical" if sev == "high" else "high"
                findings.append(
                    Finding(
                        repo=repo,
                        visibility=visibility,
                        category="hygiene",
                        severity=effective_sev,
                        rule_id=rule_id,
                        title=title + (" (public repo!)" if visibility == "public" else ""),
                        file=p,
                        line=None,
                        snippet=f"Sensitive file tracked in git on {visibility} repository.",
                        recommendation="Remove this file from git (git rm --cached) and purge history with git-filter-repo if it holds real secrets; add it to .gitignore and rotate exposed credentials.",
                        url=f"{web_base_url}/{p}" if web_base_url else "",
                    )
                )
                break

    return findings


def parse_dependencies(path: str, content: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Return (pinned_packages[(ecosystem, name, version)], risky_specs[(name, spec, reason)])."""
    pinned: list[tuple[str, str, str]] = []
    risky: list[tuple[str, str, str]] = []
    base = os.path.basename(path).lower()

    if base == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return pinned, risky
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                if not isinstance(spec, str):
                    continue
                s = spec.strip()
                if s in ("*", "latest", "next") or s.startswith(("http://", "git+http://")):
                    risky.append((name, s, f"Unpinned or insecure {section} spec ({s})"))
                elif re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?", s):
                    pinned.append(("npm", name, s))

    elif base == "package-lock.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return pinned, risky
        packages = data.get("packages")
        if isinstance(packages, dict):
            for key, meta in packages.items():
                if not key or not isinstance(meta, dict):
                    continue
                ver = meta.get("version")
                if not isinstance(ver, str):
                    continue
                name = key.split("node_modules/")[-1]
                if name and ver:
                    pinned.append(("npm", name, ver))
        elif isinstance(data.get("dependencies"), dict):
            for name, meta in data["dependencies"].items():
                if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                    pinned.append(("npm", name, meta["version"]))

    elif base == "requirements.txt":
        for raw in content.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.\-+]+)", line)
            if m:
                pinned.append(("PyPI", m.group(1), m.group(2)))
                continue
            m_un = re.match(r"^([A-Za-z0-9_.\-]+)\s*(>=.*|\*.*)?$", line)
            if m_un and not m_un.group(2):
                risky.append((m_un.group(1), "(unpinned)", "No version pin in requirements.txt"))

    elif base == "go.mod":
        for raw in content.splitlines():
            line = raw.strip()
            if line.startswith(("module ", "go ", "require (", ")", "//", "replace ", "exclude ")):
                continue
            line = line.removeprefix("require ").strip()
            m = re.match(r"^([A-Za-z0-9_.\-/]+)\s+(v\d+\.\d+\.\d+[0-9A-Za-z.\-+]*)", line)
            if m:
                pinned.append(("Go", m.group(1), m.group(2)))

    elif base == "cargo.lock":
        name = None
        for raw in content.splitlines():
            line = raw.strip()
            if line == "[[package]]":
                name = None
            elif line.startswith("name = "):
                name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = ") and name:
                ver = line.split("=", 1)[1].strip().strip('"')
                pinned.append(("crates.io", name, ver))
                name = None

    # Deduplicate while preserving order and cap for query speed
    seen: set[tuple[str, str, str]] = set()
    uniq_pinned: list[tuple[str, str, str]] = []
    for item in pinned:
        if item not in seen:
            seen.add(item)
            uniq_pinned.append(item)
    return uniq_pinned[:150], risky[:30]


def _version_tuple(v: str) -> tuple[int, ...] | None:
    nums = re.findall(r"\d+", v)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:4])


def query_osv_batch(
    packages: list[tuple[str, str, str]],
    timeout: int = 8,
) -> tuple[dict[tuple[str, str, str], list[dict[str, Any]]], bool]:
    """Query OSV.dev batch endpoint. Returns (vulns_map, online_ok)."""
    if not packages:
        return {}, True
    queries = [
        {"package": {"ecosystem": eco, "name": name}, "version": ver}
        for eco, name, ver in packages
    ]
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "repo-security-guard/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return {}, False

    results = payload.get("results", [])
    vulns_map: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for pkg, res in zip(packages, results):
        vulns = res.get("vulns") or []
        if vulns:
            vulns_map[pkg] = vulns
    return vulns_map, True


def scan_dependencies(
    repo: str,
    visibility: str,
    path: str,
    content: str,
    web_base_url: str,
    use_osv: bool = True,
) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    pinned, risky = parse_dependencies(path, content)
    file_url = f"{web_base_url}/{path}" if web_base_url else ""

    for name, spec, reason in risky:
        findings.append(
            Finding(
                repo=repo,
                visibility=visibility,
                category="dependencies",
                severity="low",
                rule_id="DEP-001",
                title=f"Unpinned dependency: {name}",
                file=path,
                line=None,
                snippet=f"{name}: {spec} — {reason}",
                recommendation="Pin dependencies to exact versions (or commit a lockfile) and verify upgrades intentionally.",
                url=file_url,
            )
        )

    osv_ok = True
    if use_osv and pinned:
        vulns_map, osv_ok = query_osv_batch(pinned)
        for (eco, name, ver), vulns in vulns_map.items():
            ids = [v.get("id", "ADV") for v in vulns[:4]]
            more = f" (+{len(vulns) - 4} more)" if len(vulns) > 4 else ""
            sev = "high" if len(vulns) >= 1 else "medium"
            findings.append(
                Finding(
                    repo=repo,
                    visibility=visibility,
                    category="dependencies",
                    severity=sev,
                    rule_id="DEP-OSV",
                    title=f"Known vulnerability in {name}@{ver} ({eco})",
                    file=path,
                    line=None,
                    snippet=f"{len(vulns)} advisory/advisories from OSV.dev: {', '.join(ids)}{more}",
                    recommendation=f"Upgrade {name} to a patched release and review the advisory at https://osv.dev/vulnerability/{ids[0]}.",
                    url=f"https://osv.dev/vulnerability/{ids[0]}",
                )
            )
    else:
        osv_ok = not use_osv

    if not osv_ok and pinned:
        # Offline fallback heuristics for notorious older versions
        for eco, name, ver in pinned:
            vt = _version_tuple(ver)
            if not vt:
                continue
            for o_eco, o_name, max_bad, msg in OFFLINE_DEP_CHECKS:
                if eco.lower() == o_eco.lower() and name.lower() == o_name.lower():
                    mt = _version_tuple(max_bad)
                    if mt and vt <= mt:
                        findings.append(
                            Finding(
                                repo=repo,
                                visibility=visibility,
                                category="dependencies",
                                severity="high",
                                rule_id="DEP-OFF",
                                title=f"Known risky package version: {name}@{ver}",
                                file=path,
                                line=None,
                                snippet=msg,
                                recommendation=f"Upgrade {name} to the latest patched version.",
                                url=file_url,
                            )
                        )

    return findings, osv_ok


def compute_score(findings: list[Finding]) -> int:
    penalty = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    return max(0, 100 - min(100, penalty))


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": len(findings)}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts
