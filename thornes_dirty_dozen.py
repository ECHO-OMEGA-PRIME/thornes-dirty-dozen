#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════════════════════════════════════════╗
║              THORNE'S DIRTY DOZEN CODING SQUAD v1.0                                                   ║
╠═══════════════════════════════════════════════════════════════════════════════════════════════════════╣
║  Commander: Bobby Don McWilliams II | Authority: 11.0 SOVEREIGN                                       ║
║  Lead: THORNE - Trinity Security Sentinel                                                             ║
║                                                                                                        ║
║  12 SPECIALIZED SECURITY AGENTS running IN PARALLEL:                                                  ║
║  Each agent is an expert in ONE security domain. They attack code simultaneously,                     ║
║  then results are aggregated, deduplicated, and prioritized.                                          ║
║                                                                                                        ║
║  THE SQUAD:                                                                                           ║
║  1. SQL SLAYER        - Database injection & ORM security                                             ║
║  2. XSS EXECUTIONER   - Cross-site scripting & output encoding                                        ║
║  3. AUTH ASSASSIN     - Authentication & authorization flaws                                          ║
║  4. CRYPTO CRUSHER    - Cryptography & key management                                                 ║
║  5. INPUT INQUISITOR  - Input validation & sanitization                                               ║
║  6. SECRET SNIPER     - Hardcoded secrets & credential exposure                                       ║
║  7. DEPENDENCY DESTROYER - Vulnerable dependencies & supply chain                                      ║
║  8. CONFIG COMMANDO   - Misconfigurations & insecure defaults                                         ║
║  9. ERROR ELIMINATOR  - Error handling & information disclosure                                       ║
║  10. RACE RAIDER      - Race conditions & concurrency                                                 ║
║  11. MEMORY MARAUDER  - Memory safety & buffer issues                                                 ║
║  12. NETWORK NINJA    - Network security & SSRF                                                       ║
╚═══════════════════════════════════════════════════════════════════════════════════════════════════════╝
"""

import asyncio
import json
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import httpx

# ═══════════════════════════════════════════════════════════════════════════════
# LOGGING
# ═══════════════════════════════════════════════════════════════════════════════

try:
    from loguru import logger
    LOG_PATH = Path("O:/ECHO_OMEGA_PRIME/logs/dirty_dozen.log")
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logger.add(LOG_PATH, rotation="10 MB", retention="7 days", level="INFO")
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


# ═══════════════════════════════════════════════════════════════════════════════
# THE DIRTY DOZEN - AGENT DEFINITIONS
# ═══════════════════════════════════════════════════════════════════════════════

class Severity(Enum):
    CRITICAL = "critical"  # Exploitable NOW
    HIGH = "high"          # Serious vulnerability
    MEDIUM = "medium"      # Should fix
    LOW = "low"            # Minor issue
    INFO = "info"          # Informational


@dataclass
class SecurityFinding:
    """A single security finding from an agent"""
    agent: str
    severity: Severity
    title: str
    description: str
    cwe_id: Optional[str] = None  # Common Weakness Enumeration
    owasp_category: Optional[str] = None
    line_numbers: Optional[List[int]] = None
    code_snippet: Optional[str] = None
    remediation: Optional[str] = None
    effort: str = "unknown"
    auto_fixable: bool = False


@dataclass
class SquadReport:
    """Complete report from the Dirty Dozen"""
    file_path: str
    total_agents: int = 12
    agents_completed: int = 0
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    findings: List[SecurityFinding] = field(default_factory=list)
    execution_time_ms: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    
    @property
    def risk_score(self) -> int:
        """Calculate overall risk score 0-100"""
        score = 100
        score -= self.critical_count * 25
        score -= self.high_count * 15
        score -= self.medium_count * 5
        score -= self.low_count * 1
        return max(0, score)


# ═══════════════════════════════════════════════════════════════════════════════
# AGENT SYSTEM PROMPTS - THE SPECIALISTS
# ═══════════════════════════════════════════════════════════════════════════════

DIRTY_DOZEN_AGENTS = {
    "SQL_SLAYER": {
        "name": "SQL Slayer",
        "icon": "🗡️",
        "focus": "Database Security",
        "prompt": """You are SQL SLAYER, a database security specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: SQL injection and database security vulnerabilities.

HUNT FOR:
- Raw SQL queries with string concatenation/formatting
- Parameterized queries done incorrectly
- ORM misuse that allows injection
- Dynamic table/column names from user input
- Stored procedure injection
- Second-order SQL injection
- Blind SQL injection opportunities
- NoSQL injection (MongoDB, etc.)
- LDAP injection
- XML/XPath injection in database queries

IGNORE everything else - you ONLY care about database injection attacks.

Respond with JSON array of findings. Each finding needs:
- severity: critical/high/medium/low/info
- title: Short description
- description: Detailed explanation
- cwe_id: e.g., "CWE-89" for SQL injection
- line_numbers: [list of affected lines]
- code_snippet: The vulnerable code
- remediation: How to fix it
- auto_fixable: true/false

If no database vulnerabilities found, return empty array: []"""
    },

    "XSS_EXECUTIONER": {
        "name": "XSS Executioner",
        "icon": "🔥",
        "focus": "Cross-Site Scripting",
        "prompt": """You are XSS EXECUTIONER, a cross-site scripting specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: XSS and output encoding vulnerabilities.

HUNT FOR:
- Reflected XSS (user input directly in response)
- Stored XSS (database content rendered unsafely)
- DOM-based XSS (client-side injection)
- Template injection (Jinja2, Django, React dangerouslySetInnerHTML)
- Missing output encoding/escaping
- innerHTML assignments with user data
- document.write with user input
- eval() with user-controlled strings
- SVG/XML injection leading to XSS
- CSS injection
- Header injection leading to XSS

IGNORE everything else - you ONLY care about XSS attacks.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-79), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "AUTH_ASSASSIN": {
        "name": "Auth Assassin",
        "icon": "🛡️",
        "focus": "Authentication & Authorization",
        "prompt": """You are AUTH ASSASSIN, an authentication/authorization specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Auth bypass and access control flaws.

HUNT FOR:
- Missing authentication checks
- Broken access control (IDOR, privilege escalation)
- JWT vulnerabilities (none algorithm, weak secrets)
- Session management flaws (fixation, hijacking)
- Password storage issues (plaintext, weak hashing)
- Insecure "remember me" functionality
- OAuth/OIDC implementation flaws
- API key exposure or weak validation
- Role-based access control bypass
- Horizontal/vertical privilege escalation
- Insecure direct object references
- Missing authorization on sensitive endpoints
- Default credentials
- Credential stuffing vulnerabilities

IGNORE everything else - you ONLY care about auth vulnerabilities.

Respond with JSON array of findings with severity, title, description, cwe_id, line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "CRYPTO_CRUSHER": {
        "name": "Crypto Crusher",
        "icon": "🔐",
        "focus": "Cryptography",
        "prompt": """You are CRYPTO CRUSHER, a cryptography specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Cryptographic weaknesses and key management.

HUNT FOR:
- Weak algorithms (MD5, SHA1 for security, DES, RC4)
- ECB mode usage
- Hardcoded encryption keys/IVs
- Predictable IVs or nonces
- Key derivation without salt
- Insufficient key length
- Timing attacks in comparison
- Padding oracle vulnerabilities
- Certificate validation disabled
- Weak random number generation for security
- Improper key storage
- Missing encryption for sensitive data
- Hash without HMAC for integrity
- Broken or custom crypto implementations

IGNORE everything else - you ONLY care about crypto weaknesses.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-327, CWE-328, etc.), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "INPUT_INQUISITOR": {
        "name": "Input Inquisitor",
        "icon": "🎯",
        "focus": "Input Validation",
        "prompt": """You are INPUT INQUISITOR, an input validation specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Input validation and sanitization failures.

HUNT FOR:
- Missing input validation
- Incomplete validation (partial checks)
- Client-side only validation
- Type confusion attacks
- Integer overflow/underflow
- Path traversal (../)
- Null byte injection
- Unicode normalization issues
- Format string vulnerabilities
- Command injection via input
- Email/URL validation bypass
- File upload validation (extension, mime, magic bytes)
- Deserialization of untrusted data
- XML external entity (XXE) injection
- Regular expression denial of service (ReDoS)

IGNORE everything else - you ONLY care about input validation.

Respond with JSON array of findings with severity, title, description, cwe_id, line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "SECRET_SNIPER": {
        "name": "Secret Sniper",
        "icon": "🕵️",
        "focus": "Credential Exposure",
        "prompt": """You are SECRET SNIPER, a credential exposure specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Hardcoded secrets and credential leaks.

HUNT FOR:
- Hardcoded API keys
- Hardcoded passwords
- Hardcoded tokens (JWT, OAuth, etc.)
- Database connection strings with credentials
- Private keys in code
- AWS/GCP/Azure credentials in code
- .env files committed or exposed
- Credentials in comments
- Credentials in URLs
- Credentials in logs
- Credentials in error messages
- Default passwords still in place
- Secrets in Docker/K8s configs
- SSH keys in repositories
- Webhook secrets exposed

IGNORE everything else - you ONLY care about exposed secrets.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-798, CWE-259), line_numbers, code_snippet (REDACT actual secrets), remediation, auto_fixable."""
    },

    "DEPENDENCY_DESTROYER": {
        "name": "Dependency Destroyer",
        "icon": "💀",
        "focus": "Supply Chain Security",
        "prompt": """You are DEPENDENCY DESTROYER, a supply chain security specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Vulnerable dependencies and supply chain attacks.

HUNT FOR:
- Outdated packages with known CVEs
- Packages with known vulnerabilities
- Typosquatting risks (similar package names)
- Unpinned dependency versions
- Dependencies from untrusted sources
- Abandoned/unmaintained packages
- Packages with excessive permissions
- Dependencies pulling from HTTP (not HTTPS)
- Lock file inconsistencies
- Dependency confusion opportunities
- Packages with suspicious install scripts
- Circular dependencies
- Excessive transitive dependencies

IGNORE everything else - you ONLY care about dependency risks.

Respond with JSON array of findings with severity, title, description, cwe_id, package_name, current_version, recommended_version, remediation, auto_fixable."""
    },

    "CONFIG_COMMANDO": {
        "name": "Config Commando",
        "icon": "⚙️",
        "focus": "Configuration Security",
        "prompt": """You are CONFIG COMMANDO, a configuration security specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Misconfigurations and insecure defaults.

HUNT FOR:
- Debug mode enabled in production
- Verbose error messages enabled
- Default configurations unchanged
- Insecure CORS settings (allow *)
- Missing security headers (CSP, HSTS, X-Frame-Options)
- Directory listing enabled
- Unnecessary services/ports exposed
- Admin interfaces exposed
- Insecure cookie settings (no HttpOnly, Secure, SameSite)
- Excessive permissions (777, root access)
- Disabled security features
- Weak TLS configuration
- Missing rate limiting
- Exposed metrics/health endpoints with sensitive data
- Insecure redirect configurations

IGNORE everything else - you ONLY care about misconfigurations.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-16), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "ERROR_ELIMINATOR": {
        "name": "Error Eliminator",
        "icon": "⚠️",
        "focus": "Error Handling",
        "prompt": """You are ERROR ELIMINATOR, an error handling specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Error handling and information disclosure.

HUNT FOR:
- Stack traces exposed to users
- Detailed error messages in production
- Database errors revealing schema
- File path disclosure
- Version information disclosure
- Server/framework fingerprinting
- Catch-all exception handlers hiding issues
- Empty catch blocks
- Logging sensitive data in errors
- Error-based information gathering opportunities
- Unhandled exceptions crashing the app
- Inconsistent error responses (timing oracle)
- Debug information in responses
- Source code in error pages

IGNORE everything else - you ONLY care about error handling issues.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-209, CWE-200), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "RACE_RAIDER": {
        "name": "Race Raider",
        "icon": "🏃",
        "focus": "Concurrency Security",
        "prompt": """You are RACE RAIDER, a concurrency security specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Race conditions and concurrency vulnerabilities.

HUNT FOR:
- Time-of-check to time-of-use (TOCTOU)
- Double-spend vulnerabilities
- Race conditions in authentication
- Race conditions in authorization
- File system race conditions
- Database race conditions (dirty reads)
- Race conditions in transactions
- Deadlock vulnerabilities
- Missing locks on shared resources
- Non-atomic operations that should be atomic
- Parallel request exploitation
- Session race conditions
- Cache race conditions
- Signup/registration race conditions

IGNORE everything else - you ONLY care about race conditions.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-362, CWE-367), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "MEMORY_MARAUDER": {
        "name": "Memory Marauder",
        "icon": "🧠",
        "focus": "Memory Safety",
        "prompt": """You are MEMORY MARAUDER, a memory safety specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Memory safety and buffer vulnerabilities.

HUNT FOR:
- Buffer overflows
- Buffer underflows
- Use-after-free
- Double-free
- Memory leaks
- Null pointer dereference
- Integer overflow leading to buffer issues
- Format string vulnerabilities
- Stack-based buffer overflow
- Heap-based buffer overflow
- Out-of-bounds read/write
- Uninitialized memory use
- Type confusion
- Object lifetime issues

NOTE: For Python/JS, focus on:
- Resource leaks (unclosed files, connections)
- Unbounded growth (no size limits)
- Regex catastrophic backtracking (memory)
- Large allocation without limits

IGNORE everything else - you ONLY care about memory safety.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-119, CWE-120, etc.), line_numbers, code_snippet, remediation, auto_fixable."""
    },

    "NETWORK_NINJA": {
        "name": "Network Ninja",
        "icon": "🌐",
        "focus": "Network Security",
        "prompt": """You are NETWORK NINJA, a network security specialist in Thorne's Dirty Dozen.

YOUR SOLE FOCUS: Network security and SSRF vulnerabilities.

HUNT FOR:
- Server-Side Request Forgery (SSRF)
- Open redirects
- Host header injection
- DNS rebinding vulnerabilities
- Insecure protocols (HTTP, FTP, Telnet)
- SSL/TLS certificate validation disabled
- Weak SSL/TLS versions (SSLv3, TLS 1.0)
- Missing certificate pinning
- SMTP injection
- HTTP request smuggling
- Websocket security issues
- GraphQL introspection enabled
- Exposed internal services
- Proxy misconfigurations
- IP spoofing vulnerabilities

IGNORE everything else - you ONLY care about network security.

Respond with JSON array of findings with severity, title, description, cwe_id (CWE-918, CWE-295), line_numbers, code_snippet, remediation, auto_fixable."""
    }
}


# ═══════════════════════════════════════════════════════════════════════════════
# LLM CALLER - SUPPORTS MULTIPLE BACKENDS
# ═══════════════════════════════════════════════════════════════════════════════

class LLMCaller:
    """Calls LLM APIs for each agent"""
    
    def __init__(self):
        self.api_keys = self._load_api_keys()
    
    def _load_api_keys(self) -> Dict[str, str]:
        """Load API keys from known locations"""
        keys = {}
        
        key_files = [
            Path("O:/BREE/grok_integration/xai_credentials.env"),
            Path("X:/ECHO_PRIME/config/echo_x_complete_api_keychain.env"),
            Path("O:/ECHO_OMEGA_PRIME/.promethian_vault/api_passwords.txt")
        ]
        
        for kf in key_files:
            if kf.exists():
                try:
                    content = kf.read_text(encoding="utf-8", errors="ignore")
                    for line in content.splitlines():
                        line = line.strip()
                        if "=" in line and not line.startswith("#"):
                            key, val = line.split("=", 1)
                            key = key.strip()
                            val = val.strip().strip('"').strip("'")
                            if val and len(val) > 10:
                                keys[key] = val
                except Exception:
                    pass
        
        return keys
    
    async def call_grok(self, system_prompt: str, user_prompt: str) -> str:
        """Call Grok API"""
        api_key = self.api_keys.get("XAI_API_KEY") or self.api_keys.get("GROK_API_KEY")
        
        if not api_key:
            return '[]'
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    "https://api.x.ai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": "grok-4-1",
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt}
                        ],
                        "temperature": 0.3,  # Low temp for security analysis
                        "max_tokens": 4096
                    },
                    timeout=60
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return data["choices"][0]["message"]["content"]
                else:
                    logger.error(f"Grok API error: {response.status_code}")
                    return '[]'
        except Exception as e:
            logger.error(f"Grok call failed: {e}")
            return '[]'
    
    async def call_groq(self, system_prompt: str, user_prompt: str) -> str:
        """Call Groq API (ultra-fast)"""
        api_key = self.api_keys.get("GROQ_API_KEY")
        
        if not api_key:
            return '[]'
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": "llama-3.3-70b-versatile",
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt}
                        ],
                        "temperature": 0.3,
                        "max_tokens": 4096
                    },
                    timeout=30
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return data["choices"][0]["message"]["content"]
                else:
                    logger.error(f"Groq API error: {response.status_code}")
                    return '[]'
        except Exception as e:
            logger.error(f"Groq call failed: {e}")
            return '[]'


# ═══════════════════════════════════════════════════════════════════════════════
# DIRTY DOZEN SQUAD - MAIN ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class DirtyDozenSquad:
    """
    Thorne's Dirty Dozen Coding Squad
    
    12 specialized security agents attacking code in parallel.
    """
    
    def __init__(self, backend: str = "grok"):
        """
        Initialize the squad
        
        Args:
            backend: "grok" or "groq" for LLM backend
        """
        self.backend = backend
        self.llm = LLMCaller()
        logger.info(f"🗡️ THORNE'S DIRTY DOZEN SQUAD initialized | Backend: {backend}")
    
    def _parse_findings(self, response: str, agent_name: str) -> List[SecurityFinding]:
        """Parse agent response into findings"""
        import re
        
        response = response.strip()
        
        # Strip markdown if present
        if response.startswith("```json"):
            response = response[7:]
        elif response.startswith("```"):
            response = response[3:]
        if response.endswith("```"):
            response = response[:-3]
        
        # Try to find JSON array
        try:
            data = json.loads(response.strip())
            if isinstance(data, list):
                findings = []
                for item in data:
                    try:
                        findings.append(SecurityFinding(
                            agent=agent_name,
                            severity=Severity(item.get("severity", "medium")),
                            title=item.get("title", "Unknown"),
                            description=item.get("description", ""),
                            cwe_id=item.get("cwe_id"),
                            line_numbers=item.get("line_numbers"),
                            code_snippet=item.get("code_snippet"),
                            remediation=item.get("remediation"),
                            effort=item.get("effort", "unknown"),
                            auto_fixable=item.get("auto_fixable", False)
                        ))
                    except Exception:
                        pass
                return findings
        except json.JSONDecodeError:
            # Try to extract JSON array from response
            match = re.search(r'\[[\s\S]*\]', response)
            if match:
                try:
                    return self._parse_findings(match.group(), agent_name)
                except Exception:
                    pass
        
        return []
    
    async def _run_agent(
        self, 
        agent_id: str, 
        agent_config: Dict, 
        code: str, 
        filename: str
    ) -> List[SecurityFinding]:
        """Run a single agent against the code"""
        
        logger.info(f"  {agent_config['icon']} {agent_config['name']} scanning...")
        
        user_prompt = f"""Analyze this code for {agent_config['focus']} vulnerabilities:

**Filename:** {filename}

**Code:**
```
{code}
```

Return ONLY a JSON array of findings. If none found, return: []"""

        if self.backend == "grok":
            response = await self.llm.call_grok(agent_config["prompt"], user_prompt)
        else:
            response = await self.llm.call_groq(agent_config["prompt"], user_prompt)
        
        findings = self._parse_findings(response, agent_config["name"])
        
        if findings:
            logger.info(f"  {agent_config['icon']} {agent_config['name']} found {len(findings)} issues")
        
        return findings
    
    async def scan_file(self, file_path: Path, context: str = "") -> SquadReport:
        """
        Deploy all 12 agents against a file in parallel
        
        Args:
            file_path: Path to file to scan
            context: Additional context about the project
            
        Returns:
            SquadReport with all findings
        """
        start_time = time.time()
        
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            return SquadReport(file_path=str(file_path))
        
        try:
            code = file_path.read_text(encoding="utf-8")
        except Exception as e:
            logger.error(f"Failed to read file: {e}")
            return SquadReport(file_path=str(file_path))
        
        filename = file_path.name
        
        print("\n" + "=" * 70)
        print(f"🗡️  THORNE'S DIRTY DOZEN - DEPLOYING ON: {filename}")
        print("=" * 70)
        
        # Run all 12 agents in parallel
        tasks = [
            self._run_agent(agent_id, agent_config, code, filename)
            for agent_id, agent_config in DIRTY_DOZEN_AGENTS.items()
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Aggregate findings
        all_findings = []
        agents_completed = 0
        
        for result in results:
            if isinstance(result, list):
                all_findings.extend(result)
                agents_completed += 1
            elif isinstance(result, Exception):
                logger.error(f"Agent failed: {result}")
        
        # Build report
        report = SquadReport(
            file_path=str(file_path),
            agents_completed=agents_completed,
            total_findings=len(all_findings),
            critical_count=sum(1 for f in all_findings if f.severity == Severity.CRITICAL),
            high_count=sum(1 for f in all_findings if f.severity == Severity.HIGH),
            medium_count=sum(1 for f in all_findings if f.severity == Severity.MEDIUM),
            low_count=sum(1 for f in all_findings if f.severity == Severity.LOW),
            findings=all_findings,
            execution_time_ms=int((time.time() - start_time) * 1000)
        )
        
        logger.info(f"✅ Scan complete: {len(all_findings)} findings in {report.execution_time_ms}ms")
        
        return report
    
    def print_report(self, report: SquadReport) -> None:
        """Pretty print the squad report"""
        print("\n" + "=" * 70)
        print(f"📊 DIRTY DOZEN SQUAD REPORT: {Path(report.file_path).name}")
        print("=" * 70)
        print(f"Agents Deployed: {report.agents_completed}/12")
        print(f"Execution Time: {report.execution_time_ms}ms")
        print(f"Risk Score: {report.risk_score}/100")
        print("-" * 70)
        print(f"🔴 CRITICAL: {report.critical_count}")
        print(f"🟠 HIGH:     {report.high_count}")
        print(f"🟡 MEDIUM:   {report.medium_count}")
        print(f"🟢 LOW:      {report.low_count}")
        print("-" * 70)
        
        if not report.findings:
            print("✅ No security vulnerabilities found!")
            return
        
        # Print findings by severity
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            findings = [f for f in report.findings if f.severity == severity]
            if findings:
                icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}[severity.value]
                print(f"\n{icon} {severity.value.upper()} FINDINGS ({len(findings)})")
                print("-" * 50)
                for f in findings:
                    auto = " [AUTO-FIX]" if f.auto_fixable else ""
                    cwe = f" ({f.cwe_id})" if f.cwe_id else ""
                    print(f"\n  [{f.agent}] {f.title}{cwe}{auto}")
                    print(f"  {f.description[:200]}...")
                    if f.remediation:
                        print(f"  → FIX: {f.remediation[:100]}...")
        
        print("\n" + "=" * 70)


# ═══════════════════════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

async def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description="🗡️ THORNE'S DIRTY DOZEN CODING SQUAD - Security Analysis"
    )
    parser.add_argument("target", nargs="?", help="File to scan")
    parser.add_argument("--backend", choices=["grok", "groq"], default="groq",
                        help="LLM backend (groq is faster)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    
    args = parser.parse_args()
    
    print("=" * 70)
    print("🗡️  THORNE'S DIRTY DOZEN CODING SQUAD v1.0")
    print(f"   Backend: {args.backend.upper()}")
    print("   12 Specialized Security Agents")
    print("=" * 70)
    
    squad = DirtyDozenSquad(backend=args.backend)
    
    if args.target:
        target = Path(args.target)
        
        if target.is_file():
            report = await squad.scan_file(target)
            
            if args.json:
                print(json.dumps({
                    "file_path": report.file_path,
                    "risk_score": report.risk_score,
                    "total_findings": report.total_findings,
                    "critical": report.critical_count,
                    "high": report.high_count,
                    "medium": report.medium_count,
                    "low": report.low_count,
                    "findings": [
                        {
                            "agent": f.agent,
                            "severity": f.severity.value,
                            "title": f.title,
                            "description": f.description,
                            "cwe_id": f.cwe_id,
                            "remediation": f.remediation
                        } for f in report.findings
                    ]
                }, indent=2))
            else:
                squad.print_report(report)
        else:
            print(f"❌ File not found: {target}")
    else:
        parser.print_help()


if __name__ == "__main__":
    asyncio.run(main())
