import requests
from plugins.base import BasePlugin, ScanResult, Finding

class CORSScannerPlugin(BasePlugin):
    name = "cors_scanner"
    description = "Detects CORS misconfigurations allowing cross-origin attacks"
    version = "2.0.0"
    category = "access_control"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        dangerous_origins = [
            "https://evil.com",
            "null",
            "https://attacker.com",
            "https://malicious.site",
            "http://evil.com",
            "https://evil.com.evilsite.com",
        ]

        try:
            for origin in dangerous_origins:
                hdrs = {"Origin": origin, "User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")}
                resp = requests.get(target, headers=hdrs, timeout=10, verify=False)
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "")

                if acao == "*":
                    result.findings.append(Finding(
                        name="CORS Wildcard Origin",
                        severity="medium",
                        description="Server allows all origins (*) with CORS. Sensitive data can be accessed cross-origin.",
                        remediation="Restrict Access-Control-Allow-Origin to specific trusted origins.",
                        cvss_score=6.1, cve="CVE-2020-25696",
                        evidence=f"ACAO: * | Origin tested: {origin}",
                        url=target, category="access_control", plugin=self.name,
                    ))
                    break
                elif origin in acao and acac.lower() == "true":
                    result.findings.append(Finding(
                        name="CORS Misconfiguration - Origin Reflection with Credentials",
                        severity="high",
                        description=f"Server reflects origin '{origin}' with credentials allowed. This allows data exfiltration.",
                        remediation="Do not reflect untrusted origins. Use a whitelist approach.",
                        cvss_score=8.2, cve="CVE-2020-25696",
                        evidence=f"ACAO: {acao} | Credentials: true | Origin: {origin}",
                        url=target, category="access_control", plugin=self.name,
                    ))
                    break
                elif origin in acao:
                    result.findings.append(Finding(
                        name="CORS Origin Reflection",
                        severity="medium",
                        description=f"Server reflects arbitrary origin '{origin}' in ACAO header.",
                        remediation="Whitelist specific origins instead of reflecting dynamic origins.",
                        cvss_score=6.1, cve="",
                        evidence=f"ACAO: {acao} | Origin: {origin}",
                        url=target, category="access_control", plugin=self.name,
                    ))
                    break
                elif acao:
                    result.info.append(f"CORS ACAO: {acao} (request origin: {origin})")

            preflight_headers = {
                "Origin": "https://example.com",
                "Access-Control-Request-Method": "DELETE",
                "Access-Control-Request-Headers": "X-Custom-Header",
            }
            preflight = requests.options(target, headers=preflight_headers, timeout=10)
            acam = preflight.headers.get("Access-Control-Allow-Methods", "")
            acah = preflight.headers.get("Access-Control-Allow-Headers", "")

            if "DELETE" in acam or "PUT" in acam or "PATCH" in acam:
                result.findings.append(Finding(
                    name="Permissive CORS Methods",
                    severity="low",
                    description=f"Preflight allows dangerous methods: {acam}",
                    remediation="Restrict CORS methods to only those required.",
                    cvss_score=3.7, cve="",
                    evidence=f"ACA-Methods: {acam}",
                    url=target, category="access_control", plugin=self.name,
                ))

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
