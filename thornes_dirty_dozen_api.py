#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════════════════╗
║          THORNE'S DIRTY DOZEN — FastAPI Security Scanner API v1.0.0          ║
╠═══════════════════════════════════════════════════════════════════════════════╣
║  12-agent parallel security scanner with LLM-powered vulnerability detection ║
║  SARIF output for GitHub Security tab integration                            ║
║  Directory/batch scanning with concurrent analysis                           ║
║  Auto-fix for common vulnerability patterns                                  ║
╚═══════════════════════════════════════════════════════════════════════════════╝
"""

import asyncio
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from thornes_dirty_dozen import (
    DIRTY_DOZEN_AGENTS,
    DirtyDozenSquad,
    SecurityFinding,
    Severity,
    SquadReport,
)

try:
    from loguru import logger

    LOG_PATH = Path("O:/ECHO_OMEGA_PRIME/logs/dirty_dozen_api.log")
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logger.add(LOG_PATH, rotation="10 MB", retention="7 days", level="INFO")
except ImportError:
    import logging

    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════════════

ECHO_API_KEY = os.environ.get("ECHO_API_KEY", "echo-omega-prime-thorne-2026")
VERSION = "1.0.0"
MAX_CODE_SIZE = 500_000  # 500KB max code size
MAX_BATCH_FILES = 200
CONCURRENT_SCAN_LIMIT = 4  # max parallel file scans in batch

# In-memory scan store (production would use D1/KV)
scan_store: Dict[str, Dict[str, Any]] = {}
stats = {
    "total_scans": 0,
    "total_findings": 0,
    "findings_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
    "scans_by_language": {},
    "auto_fixes_applied": 0,
    "started_at": datetime.now().isoformat(),
}


# ═══════════════════════════════════════════════════════════════════════════════
# AUTH
# ═══════════════════════════════════════════════════════════════════════════════

async def verify_api_key(x_echo_api_key: str = Header(default=None)):
    if not x_echo_api_key or x_echo_api_key != ECHO_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


# ═══════════════════════════════════════════════════════════════════════════════
# MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class ScanCodeRequest(BaseModel):
    code: str = Field(..., max_length=MAX_CODE_SIZE, description="Source code to scan")
    filename: str = Field(default="untitled.py", description="Filename for context")
    language: str = Field(default="python", description="Programming language")
    backend: str = Field(default="groq", pattern="^(grok|groq)$", description="LLM backend")


class ScanFileRequest(BaseModel):
    file_path: str = Field(..., description="Absolute path to file on disk")
    backend: str = Field(default="groq", pattern="^(grok|groq)$")


class BatchScanRequest(BaseModel):
    directory: str = Field(..., description="Directory path to scan recursively")
    extensions: List[str] = Field(default=[".py", ".js", ".ts"], description="File extensions to include")
    backend: str = Field(default="groq", pattern="^(grok|groq)$")
    max_files: int = Field(default=50, le=MAX_BATCH_FILES, description="Max files to scan")


class AutoFixRequest(BaseModel):
    code: str = Field(..., max_length=MAX_CODE_SIZE)
    filename: str = Field(default="untitled.py")
    findings: Optional[List[Dict[str, Any]]] = Field(default=None, description="Pre-existing findings to fix")


class FindingResponse(BaseModel):
    agent: str
    severity: str
    title: str
    description: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    line_numbers: Optional[List[int]] = None
    code_snippet: Optional[str] = None
    remediation: Optional[str] = None
    effort: str = "unknown"
    auto_fixable: bool = False


class ScanResponse(BaseModel):
    scan_id: str
    file_path: str
    risk_score: int
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    agents_completed: int
    execution_time_ms: int
    timestamp: str
    findings: List[FindingResponse]


class BatchScanResponse(BaseModel):
    batch_id: str
    directory: str
    files_scanned: int
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    execution_time_ms: int
    file_reports: List[ScanResponse]


class AutoFixResponse(BaseModel):
    original_code: str
    patched_code: str
    fixes_applied: int
    fix_descriptions: List[str]
    diff_summary: str


# ═══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def finding_to_response(f: SecurityFinding) -> FindingResponse:
    return FindingResponse(
        agent=f.agent,
        severity=f.severity.value,
        title=f.title,
        description=f.description,
        cwe_id=f.cwe_id,
        owasp_category=f.owasp_category,
        line_numbers=f.line_numbers,
        code_snippet=f.code_snippet,
        remediation=f.remediation,
        effort=f.effort,
        auto_fixable=f.auto_fixable,
    )


def report_to_response(report: SquadReport, scan_id: str) -> ScanResponse:
    return ScanResponse(
        scan_id=scan_id,
        file_path=report.file_path,
        risk_score=report.risk_score,
        total_findings=report.total_findings,
        critical=report.critical_count,
        high=report.high_count,
        medium=report.medium_count,
        low=report.low_count,
        agents_completed=report.agents_completed,
        execution_time_ms=report.execution_time_ms,
        timestamp=report.timestamp,
        findings=[finding_to_response(f) for f in report.findings],
    )


def update_stats(report: SquadReport, language: str = "unknown"):
    stats["total_scans"] += 1
    stats["total_findings"] += report.total_findings
    stats["findings_by_severity"]["critical"] += report.critical_count
    stats["findings_by_severity"]["high"] += report.high_count
    stats["findings_by_severity"]["medium"] += report.medium_count
    stats["findings_by_severity"]["low"] += report.low_count
    stats["scans_by_language"][language] = stats["scans_by_language"].get(language, 0) + 1


# ═══════════════════════════════════════════════════════════════════════════════
# SARIF OUTPUT — GitHub Security Tab Compatible
# ═══════════════════════════════════════════════════════════════════════════════

def severity_to_sarif_level(severity: Severity) -> str:
    mapping = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    return mapping.get(severity, "warning")


def finding_to_sarif_rule(f: SecurityFinding, idx: int) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "id": f.cwe_id or f"THORNE-{idx:04d}",
        "name": f.title.replace(" ", ""),
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.description[:1000]},
        "defaultConfiguration": {"level": severity_to_sarif_level(f.severity)},
        "properties": {
            "tags": [f.agent, f.severity.value],
            "security-severity": {
                Severity.CRITICAL: "9.5",
                Severity.HIGH: "7.5",
                Severity.MEDIUM: "5.0",
                Severity.LOW: "2.5",
                Severity.INFO: "1.0",
            }.get(f.severity, "5.0"),
        },
    }
    if f.remediation:
        rule["help"] = {"text": f.remediation, "markdown": f"**Remediation:** {f.remediation}"}
    return rule


def finding_to_sarif_result(f: SecurityFinding, idx: int, file_path: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ruleId": f.cwe_id or f"THORNE-{idx:04d}",
        "level": severity_to_sarif_level(f.severity),
        "message": {"text": f.description[:2000]},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": file_path, "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": f.line_numbers[0] if f.line_numbers else 1,
                        "endLine": f.line_numbers[-1] if f.line_numbers and len(f.line_numbers) > 1 else (f.line_numbers[0] if f.line_numbers else 1),
                    },
                }
            }
        ],
    }
    if f.remediation:
        result["fixes"] = [
            {
                "description": {"text": f.remediation[:500]},
                "artifactChanges": [],
            }
        ]
    if f.code_snippet:
        result["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": f.code_snippet[:500]}
    return result


def report_to_sarif(report: SquadReport) -> Dict[str, Any]:
    seen_rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for idx, finding in enumerate(report.findings):
        rule_id = finding.cwe_id or f"THORNE-{idx:04d}"
        if rule_id not in seen_rules:
            seen_rules[rule_id] = finding_to_sarif_rule(finding, idx)
        results.append(finding_to_sarif_result(finding, idx, report.file_path))

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Thorne's Dirty Dozen",
                        "version": VERSION,
                        "semanticVersion": VERSION,
                        "informationUri": "https://echo-ept.com/security",
                        "rules": list(seen_rules.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.timestamp,
                        "toolExecutionNotifications": [],
                    }
                ],
            }
        ],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# AUTO-FIX ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

AUTO_FIX_PATTERNS = [
    {
        "name": "sql_injection_string_format",
        "description": "Replace f-string/format SQL with parameterized query",
        "pattern": r'cursor\.execute\(f["\'](.+?)\{(\w+)\}(.+?)["\']\)',
        "replacement": lambda m: f'cursor.execute("{m.group(1)}?{m.group(3)}", ({m.group(2)},))',
        "cwe": "CWE-89",
    },
    {
        "name": "sql_injection_percent_format",
        "description": "Replace %-format SQL with parameterized query",
        "pattern": r'cursor\.execute\(["\'](.+?)%s(.+?)["\']\s*%\s*\((.+?)\)\)',
        "replacement": lambda m: f'cursor.execute("{m.group(1)}?{m.group(2)}", ({m.group(3)},))',
        "cwe": "CWE-89",
    },
    {
        "name": "hardcoded_password",
        "description": "Replace hardcoded password with env var",
        "pattern": r'(password\s*=\s*)["\']([^"\']{4,})["\']',
        "replacement": lambda m: f'{m.group(1)}os.environ.get("APP_PASSWORD", "")',
        "cwe": "CWE-798",
    },
    {
        "name": "hardcoded_api_key",
        "description": "Replace hardcoded API key with env var",
        "pattern": r'(api_key\s*=\s*)["\']([A-Za-z0-9_\-]{20,})["\']',
        "replacement": lambda m: f'{m.group(1)}os.environ.get("API_KEY", "")',
        "cwe": "CWE-798",
    },
    {
        "name": "hardcoded_secret",
        "description": "Replace hardcoded secret with env var",
        "pattern": r'(secret\s*=\s*)["\']([^"\']{8,})["\']',
        "replacement": lambda m: f'{m.group(1)}os.environ.get("APP_SECRET", "")',
        "cwe": "CWE-798",
    },
    {
        "name": "debug_mode_enabled",
        "description": "Disable debug mode",
        "pattern": r'(debug\s*=\s*)True',
        "replacement": lambda m: f'{m.group(1)}False  # SECURITY: debug disabled',
        "cwe": "CWE-489",
    },
    {
        "name": "cors_wildcard",
        "description": "Replace wildcard CORS with specific origins",
        "pattern": r'(allow_origins\s*=\s*)\["\*"\]',
        "replacement": lambda m: f'{m.group(1)}[os.environ.get("ALLOWED_ORIGIN", "https://your-domain.com")]',
        "cwe": "CWE-942",
    },
    {
        "name": "xss_innerhtml",
        "description": "Replace innerHTML with textContent",
        "pattern": r'\.innerHTML\s*=\s*',
        "replacement": lambda m: ".textContent = ",
        "cwe": "CWE-79",
    },
    {
        "name": "eval_usage",
        "description": "Flag dangerous eval() usage",
        "pattern": r'\beval\s*\(',
        "replacement": lambda m: "# SECURITY: eval() removed — use ast.literal_eval() or json.loads() instead\n# eval(",
        "cwe": "CWE-95",
    },
    {
        "name": "ssl_verify_disabled",
        "description": "Re-enable SSL verification",
        "pattern": r'(verify\s*=\s*)False',
        "replacement": lambda m: f'{m.group(1)}True  # SECURITY: SSL verification enabled',
        "cwe": "CWE-295",
    },
    {
        "name": "missing_input_validation_flask",
        "description": "Add input length check for Flask request.args",
        "pattern": r'(request\.args\.get\(["\'](\w+)["\']\))',
        "replacement": lambda m: f'(lambda v: v if v and len(v) < 1000 else None)({m.group(1)})',
        "cwe": "CWE-20",
    },
]


def apply_auto_fixes(code: str, findings: Optional[List[Dict[str, Any]]] = None) -> AutoFixResponse:
    patched = code
    fixes_applied = 0
    fix_descriptions: List[str] = []

    for pattern_def in AUTO_FIX_PATTERNS:
        regex = re.compile(pattern_def["pattern"], re.IGNORECASE)
        matches = list(regex.finditer(patched))
        if matches:
            patched = regex.sub(pattern_def["replacement"], patched)
            count = len(matches)
            fixes_applied += count
            fix_descriptions.append(
                f"[{pattern_def['cwe']}] {pattern_def['description']} ({count} occurrence{'s' if count > 1 else ''})"
            )

    # Generate diff summary
    orig_lines = code.splitlines()
    patch_lines = patched.splitlines()
    changed_lines = sum(1 for a, b in zip(orig_lines, patch_lines) if a != b)
    added_lines = max(0, len(patch_lines) - len(orig_lines))

    diff_summary = f"{changed_lines} lines modified, {added_lines} lines added, {fixes_applied} fixes applied"

    return AutoFixResponse(
        original_code=code,
        patched_code=patched,
        fixes_applied=fixes_applied,
        fix_descriptions=fix_descriptions,
        diff_summary=diff_summary,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# FASTAPI APP
# ═══════════════════════════════════════════════════════════════════════════════

app = FastAPI(
    title="Thorne's Dirty Dozen",
    description="12-agent parallel security scanner with LLM-powered vulnerability detection",
    version=VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://echo-ept.com",
        "https://echo-op.com",
        "http://localhost:3000",
        "http://localhost:3001",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/health")
async def health():
    return {
        "status": "operational",
        "version": VERSION,
        "agents": len(DIRTY_DOZEN_AGENTS),
        "agent_names": [a["name"] for a in DIRTY_DOZEN_AGENTS.values()],
        "backends": ["grok", "groq"],
        "auto_fix_patterns": len(AUTO_FIX_PATTERNS),
        "total_scans": stats["total_scans"],
        "uptime_since": stats["started_at"],
    }


@app.get("/agents")
async def list_agents():
    agents = []
    for agent_id, config in DIRTY_DOZEN_AGENTS.items():
        agents.append({
            "id": agent_id,
            "name": config["name"],
            "icon": config["icon"],
            "focus": config["focus"],
            "description": config["prompt"].split("\n\n")[0].strip(),
        })
    return {"agents": agents, "total": len(agents)}


@app.get("/stats")
async def get_stats():
    return {
        "version": VERSION,
        **stats,
        "stored_scans": len(scan_store),
    }


@app.post("/scan/code", dependencies=[Depends(verify_api_key)], response_model=ScanResponse)
async def scan_code(req: ScanCodeRequest):
    """Scan a code snippet with all 12 agents in parallel."""
    scan_id = str(uuid.uuid4())[:12]
    squad = DirtyDozenSquad(backend=req.backend)

    # Create a temp report using the squad's internal methods
    start_time = time.time()

    tasks = [
        squad._run_agent(agent_id, agent_config, req.code, req.filename)
        for agent_id, agent_config in DIRTY_DOZEN_AGENTS.items()
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    all_findings: List[SecurityFinding] = []
    agents_completed = 0
    for result in results:
        if isinstance(result, list):
            all_findings.extend(result)
            agents_completed += 1

    report = SquadReport(
        file_path=req.filename,
        agents_completed=agents_completed,
        total_findings=len(all_findings),
        critical_count=sum(1 for f in all_findings if f.severity == Severity.CRITICAL),
        high_count=sum(1 for f in all_findings if f.severity == Severity.HIGH),
        medium_count=sum(1 for f in all_findings if f.severity == Severity.MEDIUM),
        low_count=sum(1 for f in all_findings if f.severity == Severity.LOW),
        findings=all_findings,
        execution_time_ms=int((time.time() - start_time) * 1000),
    )

    response = report_to_response(report, scan_id)
    scan_store[scan_id] = {
        "response": response.model_dump(),
        "sarif": report_to_sarif(report),
        "report": report,
    }
    update_stats(report, req.language)

    logger.info(f"Scan {scan_id}: {report.total_findings} findings in {report.execution_time_ms}ms")
    return response


@app.post("/scan/file", dependencies=[Depends(verify_api_key)], response_model=ScanResponse)
async def scan_file(req: ScanFileRequest):
    """Scan a file on disk with all 12 agents."""
    file_path = Path(req.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=404, detail=f"File not found: {req.file_path}")
    if not file_path.is_file():
        raise HTTPException(status_code=400, detail="Path is not a file")
    if file_path.stat().st_size > MAX_CODE_SIZE:
        raise HTTPException(status_code=413, detail=f"File too large (max {MAX_CODE_SIZE} bytes)")

    scan_id = str(uuid.uuid4())[:12]
    squad = DirtyDozenSquad(backend=req.backend)
    report = await squad.scan_file(file_path)

    response = report_to_response(report, scan_id)
    scan_store[scan_id] = {
        "response": response.model_dump(),
        "sarif": report_to_sarif(report),
        "report": report,
    }

    ext = file_path.suffix.lstrip(".")
    update_stats(report, ext or "unknown")

    return response


@app.post("/scan/batch", dependencies=[Depends(verify_api_key)], response_model=BatchScanResponse)
async def scan_batch(req: BatchScanRequest):
    """Scan an entire directory recursively with all 12 agents per file."""
    dir_path = Path(req.directory)
    if not dir_path.exists() or not dir_path.is_dir():
        raise HTTPException(status_code=404, detail=f"Directory not found: {req.directory}")

    # Collect files
    files_to_scan: List[Path] = []
    for ext in req.extensions:
        ext_clean = ext if ext.startswith(".") else f".{ext}"
        files_to_scan.extend(dir_path.rglob(f"*{ext_clean}"))

    # Filter out too-large files and limit count
    files_to_scan = [
        f for f in files_to_scan
        if f.is_file() and f.stat().st_size <= MAX_CODE_SIZE
    ][:req.max_files]

    if not files_to_scan:
        raise HTTPException(status_code=400, detail="No matching files found in directory")

    batch_id = str(uuid.uuid4())[:12]
    start_time = time.time()
    squad = DirtyDozenSquad(backend=req.backend)
    semaphore = asyncio.Semaphore(CONCURRENT_SCAN_LIMIT)

    async def scan_one(fp: Path) -> ScanResponse:
        async with semaphore:
            report = await squad.scan_file(fp)
            sid = str(uuid.uuid4())[:12]
            resp = report_to_response(report, sid)
            scan_store[sid] = {
                "response": resp.model_dump(),
                "sarif": report_to_sarif(report),
                "report": report,
            }
            update_stats(report, fp.suffix.lstrip("."))
            return resp

    file_reports = await asyncio.gather(
        *[scan_one(f) for f in files_to_scan],
        return_exceptions=True,
    )

    valid_reports: List[ScanResponse] = [r for r in file_reports if isinstance(r, ScanResponse)]

    total_findings = sum(r.total_findings for r in valid_reports)
    total_critical = sum(r.critical for r in valid_reports)
    total_high = sum(r.high for r in valid_reports)
    total_medium = sum(r.medium for r in valid_reports)
    total_low = sum(r.low for r in valid_reports)

    return BatchScanResponse(
        batch_id=batch_id,
        directory=req.directory,
        files_scanned=len(valid_reports),
        total_findings=total_findings,
        critical=total_critical,
        high=total_high,
        medium=total_medium,
        low=total_low,
        execution_time_ms=int((time.time() - start_time) * 1000),
        file_reports=valid_reports,
    )


@app.get("/scan/{scan_id}", dependencies=[Depends(verify_api_key)])
async def get_scan(scan_id: str):
    """Retrieve a previous scan result by ID."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    return scan_store[scan_id]["response"]


@app.get("/scan/{scan_id}/sarif", dependencies=[Depends(verify_api_key)])
async def get_sarif(scan_id: str):
    """Get SARIF output for GitHub Security tab integration."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    return scan_store[scan_id]["sarif"]


@app.post("/fix", dependencies=[Depends(verify_api_key)], response_model=AutoFixResponse)
async def auto_fix(req: AutoFixRequest):
    """Apply auto-fixes to code for common vulnerability patterns."""
    result = apply_auto_fixes(req.code, req.findings)
    stats["auto_fixes_applied"] += result.fixes_applied
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import uvicorn

    logger.info("Starting Thorne's Dirty Dozen API on port 8430")
    uvicorn.run(app, host="0.0.0.0", port=8430, log_level="info")
