import re
import requests
from plugins.base import BasePlugin, ScanResult, Finding

class CookieScannerPlugin(BasePlugin):
    name = "cookie_scanner"
    description = "Audits cookie security attributes and sensitive cookie exposure"
    version = "2.0.0"
    category = "authentication"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            resp = self.make_request(requests.Session(), target)
            cookies = resp.headers.get("set-cookie", "")

            if not cookies:
                result.info.append("No cookies set by the target")
            else:
                cookie_list = [c.strip() for c in re.split(r'(?<=[;,])\s*', cookies) if c.strip()]
                parsed = {}
                for c in cookie_list:
                    parts = [p.strip() for p in c.split(";")]
                    if "=" in parts[0]:
                        name, value = parts[0].split("=", 1)
                        attrs = parts[1:]
                        parsed[name] = {"value": value, "attrs": attrs}

                for name, info in parsed.items():
                    attrs_lower = [a.lower() for a in info["attrs"]]
                    name_lower = name.lower()

                    if "secure" not in attrs_lower:
                        result.findings.append(Finding(
                            name=f"Cookie '{name}' missing Secure flag",
                            severity="high",
                            description=f"Cookie '{name}' is transmitted over HTTP. Sensitive cookies must use Secure flag.",
                            remediation="Add the Secure flag to all cookies containing sensitive data.",
                            cvss_score=5.9, cve="CVE-2020-7071",
                            evidence=f"Cookie: {name} | Attributes: {', '.join(info['attrs'])}",
                            url=target, category="authentication", plugin=self.name,
                        ))

                    if "httponly" not in attrs_lower:
                        result.findings.append(Finding(
                            name=f"Cookie '{name}' missing HttpOnly flag",
                            severity="medium",
                            description=f"Cookie '{name}' accessible via JavaScript, enabling XSS-based cookie theft.",
                            remediation="Add the HttpOnly flag to prevent client-side access.",
                            cvss_score=5.3, cve="CVE-2020-7071",
                            evidence=f"Cookie: {name} | Attributes: {', '.join(info['attrs'])}",
                            url=target, category="authentication", plugin=self.name,
                        ))

                    if "samesite" not in attrs_lower:
                        if any(s in name_lower for s in ["session", "token", "auth", "sid", "jwt"]):
                            result.findings.append(Finding(
                                name=f"Session cookie '{name}' missing SameSite flag",
                                severity="medium",
                                description=f"Session cookie '{name}' lacks SameSite, vulnerable to CSRF.",
                                remediation="Add 'SameSite=Lax' or 'SameSite=Strict' to the cookie.",
                                cvss_score=4.3, cve="CVE-2021-23842",
                                evidence=f"Cookie: {name} | Attributes: {', '.join(info['attrs'])}",
                                url=target, category="authentication", plugin=self.name,
                            ))
                    else:
                        for a in info["attrs"]:
                            if "samesite" in a.lower() and "none" in a.lower():
                                result.findings.append(Finding(
                                    name=f"Cookie '{name}' uses SameSite=None",
                                    severity="low",
                                    description=f"Cookie '{name}' uses SameSite=None which allows cross-site requests.",
                                    remediation="Use SameSite=Lax or SameSite=Strict unless cross-site needs are explicit.",
                                    cvss_score=3.1, cve="",
                                    evidence=f"Cookie: {name} | {a}",
                                    url=target, category="authentication", plugin=self.name,
                                ))

                    if not any(attr.startswith("max-age") or "expires" in attr.split("=")[0].lower()
                               for attr in info["attrs"]):
                        result.info.append(f"Cookie '{name}' has no explicit expiration (session cookie)")

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
