import requests
from plugins.base import BasePlugin, ScanResult, Finding

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HTTP Strict Transport Security (HSTS)",
        "severity": "high",
        "description": "Missing HSTS header. Without HSTS, the site is vulnerable to SSL stripping and downgrade attacks.",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' header.",
        "cvss": 7.4,
        "cve": "",
    },
    "content-security-policy": {
        "name": "Content Security Policy (CSP)",
        "severity": "high",
        "description": "Missing CSP header. Without CSP, the site is vulnerable to XSS and data injection attacks.",
        "remediation": "Implement a Content-Security-Policy header with appropriate directives.",
        "cvss": 7.2,
        "cve": "",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "severity": "medium",
        "description": "Missing X-Content-Type-Options: nosniff header. Browser may MIME-sniff responses.",
        "remediation": "Add 'X-Content-Type-Options: nosniff' header.",
        "cvss": 5.3,
        "cve": "CVE-2012-5374",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "severity": "medium",
        "description": "Missing X-Frame-Options header. Site may be vulnerable to clickjacking.",
        "remediation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' header.",
        "cvss": 4.3,
        "cve": "CVE-2021-23842",
    },
    "x-xss-protection": {
        "name": "X-XSS-Protection",
        "severity": "low",
        "description": "Missing X-XSS-Protection header.",
        "remediation": "Add 'X-XSS-Protection: 1; mode=block' header.",
        "cvss": 3.1,
        "cve": "",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "severity": "low",
        "description": "Missing Referrer-Policy header. Referrer information may leak in cross-origin requests.",
        "remediation": "Add 'Referrer-Policy: strict-origin-when-cross-origin' header.",
        "cvss": 2.6,
        "cve": "",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "severity": "low",
        "description": "Missing Permissions-Policy header. Browser features are not restricted.",
        "remediation": "Add a Permissions-Policy header restricting unnecessary features.",
        "cvss": 2.1,
        "cve": "",
    },
    "access-control-allow-origin": {
        "name": "CORS Allow-Origin: wildcard",
        "severity": "medium",
        "description": "CORS allows all origins (*). This can expose sensitive data cross-origin.",
        "remediation": "Restrict Access-Control-Allow-Origin to specific trusted origins.",
        "cvss": 6.1,
        "cve": "CVE-2020-25696",
    },
    "cache-control": {
        "name": "Cache-Control for sensitive data",
        "severity": "medium",
        "description": "Missing or weak Cache-Control header for sensitive responses.",
        "remediation": "Add 'Cache-Control: no-store, no-cache, must-revalidate' for sensitive pages.",
        "cvss": 4.0,
        "cve": "",
    },
}

class SecurityHeadersPlugin(BasePlugin):
    name = "security_headers"
    description = "Audits HTTP security headers for compliance and best practices"
    version = "2.1.0"
    category = "hardening"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            resp = self.make_request(requests.Session(), target)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            result.info.append(f"Status: {resp.status_code}, Headers: {len(headers)}")

            for hdr, info in SECURITY_HEADERS.items():
                if hdr == "access-control-allow-origin":
                    val = headers.get(hdr, "")
                    if val.strip() == "*":
                        result.findings.append(Finding(
                            name=info["name"], severity=info["severity"],
                            description=info["description"], remediation=info["remediation"],
                            cvss_score=info["cvss"], cve=info.get("cve", ""),
                            evidence=f"Access-Control-Allow-Origin: {val}",
                            url=target, category="hardening", plugin=self.name,
                        ))
                    continue

                if hdr not in headers:
                    result.findings.append(Finding(
                        name=info["name"], severity=info["severity"],
                        description=info["description"], remediation=info["remediation"],
                        cvss_score=info["cvss"], cve=info.get("cve", ""),
                        url=target, category="hardening", plugin=self.name,
                    ))
                else:
                    result.info.append(f"{hdr}: {headers[hdr]}")

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
