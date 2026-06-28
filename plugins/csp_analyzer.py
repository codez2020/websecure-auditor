import requests
from plugins.base import BasePlugin, ScanResult, Finding

class CSPAnalyzerPlugin(BasePlugin):
    name = "csp_analyzer"
    description = "Deep Content Security Policy analysis for bypasses and weaknesses"
    version = "2.0.0"
    category = "hardening"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            resp = self.make_request(requests.Session(), target)
            csp = resp.headers.get("content-security-policy", "")
            csp_report = resp.headers.get("content-security-policy-report-only", "")

            if not csp and not csp_report:
                result.findings.append(Finding(
                    name="No CSP Header",
                    severity="high",
                    description="No Content Security Policy header found. Site is fully exposed to XSS and data injection.",
                    remediation="Implement a strict CSP header. Start with: default-src 'self'",
                    cvss_score=7.2, cve="",
                    url=target, category="hardening", plugin=self.name,
                ))
            else:
                policy = csp or csp_report
                result.info.append(f"CSP: {policy[:300]}")

                directives = {}
                for part in policy.split(";"):
                    part = part.strip()
                    if not part:
                        continue
                    parts = part.split(None, 1)
                    if len(parts) == 2:
                        directives[parts[0].strip()] = parts[1].strip()

                checks = [
                    ("unsafe-inline", "high", "CSP allows 'unsafe-inline' in scripts/styles, enabling XSS bypass.",
                     "Use nonces or hashes instead of 'unsafe-inline'.", 7.5),
                    ("unsafe-eval", "medium", "CSP allows 'unsafe-eval', enabling eval-based XSS.",
                     "Remove 'unsafe-eval'; use JSON.parse for data parsing.", 5.3),
                    ("https://*", "medium", "CSP allows all HTTPS sources via wildcard.",
                     "Restrict script-src and style-src to specific domains.", 5.9),
                    ("http://*", "high", "CSP allows mixed HTTP content.",
                     "Use HTTPS-only sources in CSP.", 7.0),
                    ("*", "high", "CSP uses wildcard (*) in directive values.",
                     "Replace wildcards with specific, trusted origins.", 7.5),
                    ("data:", "medium", "CSP allows data: URIs, potential XSS vector.",
                     "Remove data: from script-src if possible.", 5.1),
                ]

                for keyword, severity, desc, remediation, cvss in checks:
                    if any(keyword in v.lower() for v in directives.values()):
                        result.findings.append(Finding(
                            name=f"CSP Weakness: {keyword}",
                            severity=severity, description=desc,
                            remediation=remediation, cvss_score=cvss, cve="",
                            evidence=f"CSP contains: {keyword}",
                            url=target, category="hardening", plugin=self.name,
                        ))

                if "default-src" in directives and "script-src" not in directives:
                    result.info.append("CSP relies on default-src for scripts (no explicit script-src)")

                if "frame-ancestors" not in directives:
                    result.findings.append(Finding(
                        name="Missing frame-ancestors CSP Directive",
                        severity="medium",
                        description="No frame-ancestors in CSP. Site may still be embeddable.",
                        remediation="Add 'frame-ancestors: none' to prevent clickjacking.",
                        cvss_score=4.3, cve="",
                        url=target, category="hardening", plugin=self.name,
                    ))

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
