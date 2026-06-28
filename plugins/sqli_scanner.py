import requests
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from plugins.base import BasePlugin, ScanResult, Finding

SQLI_PAYLOADS = [
    ("' OR '1'='1", "' OR '1'='1"),
    ("' OR 1=1--", "' OR 1=1--"),
    ("' UNION SELECT NULL--", "' UNION SELECT NULL--"),
    ("1' AND 1=1--", "1' AND 1=1--"),
    ("1' AND 1=2--", "1' AND 1=2--"),
    ("' WAITFOR DELAY '0:0:5'--", "mssql_time"),
    ("' OR SLEEP(5)--", "mysql_time"),
    ("admin'--", "admin'--"),
    ("'; DROP TABLE users--", "'; DROP TABLE users--"),
]

ERROR_PATTERNS = [
    "SQL syntax.*MySQL", "Warning.*mysql_", "MySQLSyntaxErrorException",
    "valid MySQL result", "PostgreSQL.*ERROR", "Warning.*\\Wpg_",
    "valid PostgreSQL result", "Microsoft OLE DB", "Microsoft Access",
    "Driver.*SQL Server", "ODBC Driver", "SQL Server.*Error",
    "ORA-[0-9]{5}", "Oracle.*Driver", "SQLite/JDBCDriver",
    "SQLite.Exception", "System.Data.SQLite",
    "Unclosed quotation mark", "Incorrect syntax near",
]

class SQLInjectionPlugin(BasePlugin):
    name = "sqli_scanner"
    description = "Detects SQL injection vulnerabilities in URL parameters"
    version = "2.0.0"
    category = "injection"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            parsed = urlparse(target)
            params = parse_qs(parsed.query)

            if not params:
                result.info.append("No parameters found for SQLi testing")
            else:
                base_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", parsed.fragment))
                result.info.append(f"Testing {len(params)} parameter(s) with {len(SQLI_PAYLOADS)} SQLi payloads")

                for param_name in params:
                    for payload, payload_type in SQLI_PAYLOADS:
                        test_params = parse_qs(parsed.query)
                        test_params[param_name] = [payload]
                        test_url = base_url + "?" + urlencode(test_params, doseq=True)

                        try:
                            resp = requests.get(test_url, timeout=15, verify=False,
                                                headers={"User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")})

                            for pattern in ERROR_PATTERNS:
                                if re.search(pattern, resp.text, re.IGNORECASE):
                                    evidence_text = ""
                                    match = re.search(pattern, resp.text, re.IGNORECASE)
                                    if match:
                                        start = max(0, match.start() - 60)
                                        end = min(len(resp.text), match.end() + 60)
                                        evidence_text = resp.text[start:end]
                                    result.findings.append(Finding(
                                        name=f"Potential SQLi in '{param_name}'",
                                        severity="critical",
                                        description=f"SQL error pattern '{pattern}' detected with payload: {payload[:50]}",
                                        remediation="Use parameterized queries. Validate and sanitize all inputs.",
                                        cvss_score=9.8, cve="CVE-2023-37460",
                                        evidence=f"Param: {param_name} | Pattern: {pattern} | Context: {evidence_text[:200]}",
                                        url=test_url, category="injection", plugin=self.name,
                                    ))
                                    break

                            if payload_type.endswith("_time"):
                                elapsed = resp.elapsed.total_seconds()
                                if elapsed >= 4.5:
                                    result.findings.append(Finding(
                                        name=f"Time-Based SQLi in '{param_name}'",
                                        severity="critical",
                                        description=f"Time-based SQL injection detected with {payload[:50]}. Response delayed {elapsed:.1f}s.",
                                        remediation="Use parameterized queries. Implement input validation and WAF rules.",
                                        cvss_score=9.8, cve="CVE-2023-37460",
                                        evidence=f"Param: {param_name} | Payload: {payload[:80]} | Delay: {elapsed:.1f}s",
                                        url=test_url, category="injection", plugin=self.name,
                                    ))

                        except requests.Timeout:
                            if payload_type.endswith("_time"):
                                result.findings.append(Finding(
                                    name=f"Potential Time-Based SQLi in '{param_name}'",
                                    severity="high",
                                    description=f"Request timed out with time-based payload. May indicate blind SQL injection.",
                                    remediation="Use parameterized queries. Implement strict input validation.",
                                    cvss_score=8.6, cve="",
                                    evidence=f"Param: {param_name} | Payload: {payload[:80]} | Timeout",
                                    url=test_url, category="injection", plugin=self.name,
                                ))
                        except: pass

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
