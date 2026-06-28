import concurrent.futures
import requests
from urllib.parse import urlparse, urljoin

from plugins.base import BasePlugin, ScanResult, Finding

COMMON_PATHS = [
    "admin", "login", "wp-admin", "administrator", "backup", "backups",
    "config", "config.php", "config.json", "configuration",
    "db", "database", "dump", "sql", "phpmyadmin", "pma",
    "robots.txt", "sitemap.xml", "crossdomain.xml", ".env",
    ".git/config", ".git/HEAD", ".svn/entries", ".htaccess",
    "api", "api/v1", "api/v2", "swagger", "docs", "graphql",
    "test", "tests", "dev", "development", "staging",
    "debug", "status", "health", "healthcheck", "info.php",
    "phpinfo.php", "server-status", "server-info",
    "uploads", "files", "download", "assets",
    "token", "tokens", "keys", "certificates", "certs",
    "webdav", "cgi-bin", "cgi-bin/test.cgi",
    "shell", "cmd", "exec", "console", "terminal",
    "package.json", "package-lock.json", "composer.json",
    "Dockerfile", "docker-compose.yml", "Makefile",
    ".aws/credentials", ".azure/credentials",
    "index.php", "index.html", "default.aspx",
]

SENSITIVE_PATHS = {
    "/.env": "Environment file exposure",
    "/.git/config": "Git repository exposure",
    "/.git/HEAD": "Git repository exposure",
    "/.svn/entries": "SVN repository exposure",
    "/.htaccess": "Apache config exposure",
    "/config.php": "Configuration file exposure",
    "/config.json": "Configuration file exposure",
    "/phpinfo.php": "PHP info exposure",
    "/crossdomain.xml": "Flash crossdomain policy",
    "/wp-admin": "WordPress admin panel",
    "/phpmyadmin": "phpMyAdmin panel",
    "/server-status": "Apache server status",
    "/server-info": "Apache server info",
    "/aws/credentials": "AWS credential exposure",
    "/azure/credentials": "Azure credential exposure",
}

class DirectoryEnumPlugin(BasePlugin):
    name = "directory_enum"
    description = "Enumerates common directories and sensitive files"
    version = "2.0.0"
    category = "reconnaissance"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = __import__('time').time()

        try:
            parsed = urlparse(target)
            base = f"{parsed.scheme}://{parsed.netloc}"

            found_paths = []
            paths_to_check = COMMON_PATHS + list(SENSITIVE_PATHS.keys())

            def check_path(path):
                url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
                try:
                    resp = requests.get(url, timeout=8, allow_redirects=False,
                                        headers={"User-Agent": self.config.get("user_agent", "WebSecureAuditor/2.0")})
                    if resp.status_code in (200, 401, 403):
                        size = len(resp.content)
                        return (path, resp.status_code, size)
                except:
                    pass
                return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
                futures = {executor.submit(check_path, p): p for p in paths_to_check}
                for future in concurrent.futures.as_completed(futures):
                    result_raw = future.result()
                    if result_raw:
                        found_paths.append(result_raw)

            for path, status, size in sorted(found_paths):
                sev = "high" if path in SENSITIVE_PATHS else "medium" if status == 200 else "low"
                if status == 200 and path in SENSITIVE_PATHS:
                    result.findings.append(Finding(
                        name=f"Sensitive file exposed: {path}",
                        severity="high",
                        description=f"Sensitive path '{path}' returned 200 OK ({size} bytes). {SENSITIVE_PATHS.get(path, '')}",
                        remediation=f"Remove or restrict access to {path}. Implement authentication.",
                        cvss_score=7.5, cve="",
                        evidence=f"Path: {path} | Status: {status} | Size: {size} bytes",
                        url=base + path, category="reconnaissance", plugin=self.name,
                    ))
                elif status == 200:
                    result.findings.append(Finding(
                        name=f"Accessible path: {path}",
                        severity="low",
                        description=f"Path '{path}' is accessible (HTTP {status}).",
                        remediation="Review if this path should be publicly accessible.",
                        cvss_score=2.6, cve="",
                        evidence=f"Path: {path} | Status: {status} | Size: {size} bytes",
                        url=base + path, category="reconnaissance", plugin=self.name,
                    ))
                else:
                    result.info.append(f"{path} -> HTTP {status} ({size} bytes)")

            if not found_paths:
                result.info.append("No common directories found")

        except Exception as e:
            result.error = str(e)

        result.end_time = __import__('time').time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
