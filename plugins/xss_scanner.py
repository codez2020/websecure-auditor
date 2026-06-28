import requests
import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from plugins.base import BasePlugin, ScanResult, Finding

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "\" onmouseover=\"alert(1)\"",
    "';alert(1)//",
    "</script><script>alert(1)</script>",
]

class XSSScannerPlugin(BasePlugin):
    name = "xss_scanner"
    description = "Detects reflected Cross-Site Scripting vulnerabilities"
    version = "2.1.0"
    category = "injection"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            parsed = urlparse(target)
            params = parse_qs(parsed.query)

            if not params:
                resp = requests.get(target, timeout=10, verify=False,
                                    headers={"User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")})
                forms = re.findall(r'<form[^>]*action="([^"]*)"[^>]*>.*?</form>',
                                   resp.text, re.DOTALL | re.IGNORECASE)
                if forms:
                    result.info.append(f"Found {len(forms)} forms for potential XSS testing")
                else:
                    result.info.append("No parameters or forms found for XSS testing")

                for payload in XSS_PAYLOADS[:3]:
                    test_url = target + ("&" if parsed.query else "?") + f"q={requests.utils.quote(payload)}"
                    try:
                        test_resp = requests.get(test_url, timeout=10, verify=False,
                                                  headers={"User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")})
                        if payload in test_resp.text and payload not in (resp.text or ""):
                            result.findings.append(Finding(
                                name="Potential Reflected XSS",
                                severity="high",
                                description=f"Reflected XSS detected with payload: {payload[:50]}",
                                remediation="Properly encode all user input. Implement CSP with nonces.",
                                cvss_score=7.8, cve="CVE-2021-42567",
                                evidence=f"Payload rendered in response: {payload[:100]}",
                                url=test_url, category="injection", plugin=self.name,
                            ))
                    except: pass
            else:
                result.info.append(f"Testing {len(params)} parameter(s) with {len(XSS_PAYLOADS)} XSS payloads")
                base_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", parsed.fragment))

                for param_name, param_values in params.items():
                    original_value = param_values[0] if param_values else ""
                    for payload in XSS_PAYLOADS:
                        test_params = parse_qs(parsed.query)
                        test_params[param_name] = [payload]
                        test_url = base_url + "?" + urlencode(test_params, doseq=True)
                        try:
                            test_resp = requests.get(test_url, timeout=10, verify=False,
                                                      headers={"User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")})
                            if payload in test_resp.text:
                                context = test_resp.text[test_resp.text.index(payload)-50:test_resp.text.index(payload)+len(payload)+50]
                                result.findings.append(Finding(
                                    name=f"Reflected XSS in parameter '{param_name}'",
                                    severity="critical",
                                    description=f"Reflected XSS found in parameter '{param_name}' with payload: {payload[:60]}",
                                    remediation="Encode output based on context. Use CSP. Validate and sanitize input.",
                                    cvss_score=8.6, cve="CVE-2021-42567",
                                    evidence=f"Param: {param_name} | Context: ...{context[:150]}...",
                                    url=test_url, category="injection", plugin=self.name,
                                ))
                        except: pass

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
