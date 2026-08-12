# Thorne's Dirty Dozen

> ## ✅ TESTED AND TRANSFERRED
> This repository has been consolidated to the canonical ECHO account.
> - **New location**: https://github.com/echoomegaprime/thornes-dirty-dozen
> - **Destination commit**: `01421f764a3846c96c1d0cc0efb5e7121eedb38f`
> - **Cert Forge certificate**: `cert_c49348c78c2d53dc87b41335100856a7f9e7846a` (`PRODUCTION_READY`)
> - **GitHub App Suite**: manual receipt (blocked by build #29466) — see
>   [`.echo/repo-health.md`](https://github.com/echoomegaprime/thornes-dirty-dozen/blob/main/.echo/repo-health.md)
>   in the new repository
> - **Transfer date**: 2026-08-11
> - **🚨 Security note**: this repository shipped with a hardcoded fallback API key
>   (`echo-omega-prime-thorne-2026`) published in its own git history, and its documented
>   `export GROQ_API_KEY=...` configuration never actually worked (the code only ever
>   read three hardcoded local file paths). Both fixed at the new location — see its
>   `SECURITY.md` before deploying from either copy.

[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/bobmcwilliams4/thornes-dirty-dozen)
[![Python](https://img.shields.io/badge/python-3.11+-green.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-LIVE-brightgreen.svg)](https://echo-ept.com/security)

**12-agent parallel security scanner with LLM-powered vulnerability detection.**

Each agent is an expert in one security domain. They attack code simultaneously, then results are aggregated, deduplicated, and prioritized. Supports SARIF output for GitHub Security tab integration.

## Architecture

```
                    ┌─────────────────────────────────┐
                    │      Thorne's Dirty Dozen        │
                    │         FastAPI Server           │
                    └──────────┬──────────────────────┘
                               │
              ┌────────────────┼────────────────┐
              │                │                │
        ┌─────┴─────┐   ┌─────┴─────┐   ┌─────┴─────┐
        │  Agent 1-4 │   │ Agent 5-8  │   │ Agent 9-12│
        │ (parallel) │   │ (parallel) │   │ (parallel)│
        └─────┬─────┘   └─────┬─────┘   └─────┬─────┘
              │                │                │
              └────────────────┼────────────────┘
                               │
                    ┌──────────┴──────────┐
                    │   LLM Backend       │
                    │  (Groq / Grok)      │
                    └─────────────────────┘
```

## The Squad

| # | Agent | Focus | CWE Coverage |
|---|-------|-------|--------------|
| 1 | SQL Slayer | Database injection & ORM security | CWE-89, CWE-943 |
| 2 | XSS Executioner | Cross-site scripting & output encoding | CWE-79 |
| 3 | Auth Assassin | Authentication & authorization flaws | CWE-287, CWE-862 |
| 4 | Crypto Crusher | Cryptography & key management | CWE-327, CWE-328 |
| 5 | Input Inquisitor | Input validation & sanitization | CWE-20, CWE-22 |
| 6 | Secret Sniper | Hardcoded secrets & credential exposure | CWE-798, CWE-259 |
| 7 | Dependency Destroyer | Vulnerable dependencies & supply chain | CWE-1104 |
| 8 | Config Commando | Misconfigurations & insecure defaults | CWE-16 |
| 9 | Error Eliminator | Error handling & information disclosure | CWE-209, CWE-200 |
| 10 | Race Raider | Race conditions & concurrency | CWE-362, CWE-367 |
| 11 | Memory Marauder | Memory safety & buffer issues | CWE-119, CWE-120 |
| 12 | Network Ninja | Network security & SSRF | CWE-918, CWE-295 |

## Features

- **12 parallel agents** — each focused on one security domain for deep analysis
- **LLM-powered** — uses Groq (Llama 3.3 70B, ultra-fast) or Grok for intelligent vulnerability detection
- **SARIF output** — GitHub Security tab compatible for CI/CD integration
- **Batch scanning** — scan entire directories recursively with file extension filtering
- **Auto-fix** — 11 patterns for common vulnerabilities (SQL injection, hardcoded secrets, XSS, etc.)
- **Risk scoring** — 0-100 risk score per file based on finding severity
- **FastAPI server** — REST API with OpenAPI docs, CORS, API key auth
- **CLI mode** — standalone command-line scanner

## Installation

```bash
git clone https://github.com/bobmcwilliams4/thornes-dirty-dozen.git
cd thornes-dirty-dozen
pip install -r requirements.txt
```

## Configuration

Set your LLM API key(s) as environment variables:

```bash
# For Groq (recommended — fastest)
export GROQ_API_KEY="gsk_..."

# For Grok (xAI)
export XAI_API_KEY="xai-..."

# API authentication key
export ECHO_API_KEY="your-api-key"
```

## Usage

### CLI Mode

```bash
# Scan a single file (Groq backend, default)
python thornes_dirty_dozen.py my_app.py

# Scan with Grok backend
python thornes_dirty_dozen.py my_app.py --backend grok

# JSON output
python thornes_dirty_dozen.py my_app.py --json
```

### API Server

```bash
# Start the API server on port 8430
python thornes_dirty_dozen_api.py

# Or with uvicorn directly
uvicorn thornes_dirty_dozen_api:app --host 0.0.0.0 --port 8430
```

### API Reference

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/health` | GET | No | Health check, agent count, uptime |
| `/agents` | GET | No | List all 12 agents with descriptions |
| `/stats` | GET | No | Scan statistics (totals, by severity, by language) |
| `/scan/code` | POST | Yes | Scan a code snippet with all 12 agents |
| `/scan/file` | POST | Yes | Scan a file on disk |
| `/scan/batch` | POST | Yes | Scan a directory recursively |
| `/scan/{id}` | GET | Yes | Retrieve a previous scan result |
| `/scan/{id}/sarif` | GET | Yes | Get SARIF output for GitHub Security tab |
| `/fix` | POST | Yes | Apply auto-fixes for common vulnerabilities |

### Example: Scan Code

```bash
curl -X POST http://localhost:8430/scan/code \
  -H "Content-Type: application/json" \
  -H "X-Echo-API-Key: your-api-key" \
  -d '{
    "code": "import sqlite3\ndb = sqlite3.connect(\"app.db\")\ndb.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
    "filename": "app.py",
    "language": "python",
    "backend": "groq"
  }'
```

### Example: Batch Scan

```bash
curl -X POST http://localhost:8430/scan/batch \
  -H "Content-Type: application/json" \
  -H "X-Echo-API-Key: your-api-key" \
  -d '{
    "directory": "/path/to/project",
    "extensions": [".py", ".js", ".ts"],
    "backend": "groq",
    "max_files": 50
  }'
```

### Example: Get SARIF

```bash
# After scanning, get SARIF output for GitHub
curl http://localhost:8430/scan/abc123/sarif \
  -H "X-Echo-API-Key: your-api-key" \
  > results.sarif
```

### Example: Auto-Fix

```bash
curl -X POST http://localhost:8430/fix \
  -H "Content-Type: application/json" \
  -H "X-Echo-API-Key: your-api-key" \
  -d '{
    "code": "password = \"hunter2\"\ndb.execute(f\"SELECT * FROM users WHERE id={uid}\")"
  }'
```

## Auto-Fix Patterns

| Pattern | CWE | Description |
|---------|-----|-------------|
| SQL Injection (f-string) | CWE-89 | Converts f-string SQL to parameterized queries |
| SQL Injection (%-format) | CWE-89 | Converts %-format SQL to parameterized queries |
| Hardcoded Password | CWE-798 | Replaces with `os.environ.get()` |
| Hardcoded API Key | CWE-798 | Replaces with `os.environ.get()` |
| Hardcoded Secret | CWE-798 | Replaces with `os.environ.get()` |
| Debug Mode | CWE-489 | Disables debug mode |
| CORS Wildcard | CWE-942 | Replaces `*` with specific origin |
| XSS innerHTML | CWE-79 | Replaces with `textContent` |
| eval() Usage | CWE-95 | Comments out with safe alternative suggestion |
| SSL Verify Disabled | CWE-295 | Re-enables SSL verification |
| Missing Input Validation | CWE-20 | Adds basic length validation |

## SARIF Integration

Upload SARIF results to GitHub Security tab:

```yaml
# .github/workflows/security.yml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install -r requirements.txt
      - run: |
          python thornes_dirty_dozen_api.py &
          sleep 3
          curl -X POST http://localhost:8430/scan/batch \
            -H "X-Echo-API-Key: ${{ secrets.ECHO_API_KEY }}" \
            -H "Content-Type: application/json" \
            -d '{"directory": ".", "extensions": [".py"]}' \
            | jq -r '.file_reports[0].scan_id' > scan_id.txt
          curl http://localhost:8430/scan/$(cat scan_id.txt)/sarif \
            -H "X-Echo-API-Key: ${{ secrets.ECHO_API_KEY }}" \
            > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## Tech Stack

- **Python 3.11+** — async/await for parallel agent execution
- **FastAPI** — REST API framework with OpenAPI docs
- **httpx** — async HTTP client for LLM API calls
- **Pydantic** — request/response validation
- **loguru** — structured logging
- **Groq** — Llama 3.3 70B inference (primary, ultra-fast)
- **Grok** — xAI model (alternative backend)

## License

MIT License - see [LICENSE](LICENSE) for details.

---

*Built by [Echo Prime Technologies](https://echo-ept.com) | Part of the ECHO OMEGA PRIME platform*
