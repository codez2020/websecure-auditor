import re
import requests
from plugins.base import BasePlugin, ScanResult, Finding

TECH_PATTERNS = {
    "nginx": [r"nginx/([\d.]+)", r"Server:\s*nginx"],
    "apache": [r"Apache(?:/([\d.]+))?", r"Server:\s*Apache"],
    "iis": [r"Microsoft-IIS/([\d.]+)", r"Server:\s*Microsoft-IIS"],
    "cloudflare": [r"cloudflare", r"CF-RAY"],
    "wordpress": [r"/wp-content/", r"/wp-includes/", r"WordPress"],
    "drupal": [r"Drupal", r"SESS[0-9a-f]{32}", r"drupal"],
    "joomla": [r"joomla", r"Joomla"],
    "laravel": [r"laravel", r"Laravel"],
    "django": [r"django", r"csrftoken", r"Django"],
    "flask": [r"flask", r"Flask"],
    "express": [r"express", r"Express", r"X-Powered-By: Express"],
    "react": [r"react", r"React", r"data-react"],
    "vue": [r"vue", r"Vue", r"__vue__"],
    "angular": [r"angular", r"Angular", r"ng-app"],
    "jquery": [r"jquery", r"jQuery", r"\$\.ajax"],
    "bootstrap": [r"bootstrap", r"Bootstrap"],
    "tomcat": [r"Apache-Tomcat", r"Tomcat"],
    "jetty": [r"Jetty", r"jetty"],
    "jboss": [r"JBoss", r"jboss"],
    "weblogic": [r"WebLogic", r"weblogic"],
    "php": [r"php", r"PHP", r"X-Powered-By: PHP"],
    "asp.net": [r"ASP\.NET", r"X-AspNet-Version", r"__VIEWSTATE"],
    "python": [r"Python", r"python"],
    "ruby": [r"Ruby", r"ruby", r"Phusion"],
    "node.js": [r"Node\.?[Jj][Ss]", r"node"],
    "java": [r"Java", r"java"],
    "go": [r"Go", r"golang"],
    "rust": [r"Rust", r"actix", r"rocket"],
}

VULNERABLE_VERSIONS = {
    "nginx": [("1.20.0", "CVE-2021-23017", 7.5, "1.21.6")],
    "apache": [("2.4.49", "CVE-2021-41773", 9.8, "2.4.51"), ("2.4.50", "CVE-2021-42013", 9.8, "2.4.51")],
}

class FingerprintPlugin(BasePlugin):
    name = "fingerprint"
    description = "Identifies web technologies, frameworks, and version vulnerabilities"
    version = "2.0.0"
    category = "reconnaissance"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            resp = self.make_request(requests.Session(), target)
            body = resp.text
            headers = {k.lower(): v for k, v in resp.headers.items()}
            detected = {}

            for tech, patterns in TECH_PATTERNS.items():
                for pattern in patterns:
                    match = re.search(pattern, str(headers), re.IGNORECASE)
                    if not match:
                        match = re.search(pattern, body, re.IGNORECASE)
                    if match:
                        version = match.group(1) if match.lastindex and match.group(1) else "unknown"
                        detected[tech] = version
                        break

            if detected:
                result.info.append(f"Technologies detected: {', '.join(detected.keys())}")
                for tech, version in detected.items():
                    result.info.append(f"  {tech}: {version}")

                    if tech in VULNERABLE_VERSIONS:
                        for vuln_ver, cve, cvss, fix_ver in VULNERABLE_VERSIONS[tech]:
                            if version != "unknown" and self._version_compare(version, vuln_ver) >= 0:
                                result.findings.append(Finding(
                                    name=f"Vulnerable {tech} version: {version}",
                                    severity="critical",
                                    description=f"{tech} {version} is vulnerable to {cve}",
                                    remediation=f"Upgrade {tech} to version {fix_ver} or later.",
                                    cvss_score=cvss, cve=cve,
                                    evidence=f"{tech}: {version} | {cve} | CVSS: {cvss}",
                                    url=target, category="reconnaissance", plugin=self.name,
                                ))
            else:
                result.info.append("No specific technologies identified")

            server = headers.get("server", "")
            if server:
                result.info.append(f"Server: {server}")

            x_powered = headers.get("x-powered-by", "")
            if x_powered:
                result.info.append(f"X-Powered-By: {x_powered}")

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result

    def _version_compare(self, v1: str, v2: str) -> int:
        try:
            v1_parts = [int(x) for x in v1.split(".")]
            v2_parts = [int(x) for x in v2.split(".")]
            for i in range(max(len(v1_parts), len(v2_parts))):
                a = v1_parts[i] if i < len(v1_parts) else 0
                b = v2_parts[i] if i < len(v2_parts) else 0
                if a != b:
                    return 1 if a > b else -1
            return 0
        except:
            return -1
