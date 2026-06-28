import socket
import time
from urllib.parse import urlparse

from plugins.base import BasePlugin, ScanResult, Finding

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "RPC", 139: "NetBIOS",
    143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 873: "Rsync",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 2375: "Docker", 2376: "Docker TLS", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
    5986: "WinRM HTTPS", 6379: "Redis", 6443: "Kubernetes API",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 9000: "Portainer",
    9090: "Prometheus", 9200: "Elasticsearch", 27017: "MongoDB",
}

HIGH_RISK_PORTS = [23, 135, 139, 445, 3389, 5900]

class PortScannerPlugin(BasePlugin):
    name = "port_scanner"
    description = "Scans common ports to discover exposed services"
    version = "2.0.0"
    category = "network"
    requires_network = True

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = time.time()

        try:
            parsed = urlparse(target)
            hostname = parsed.hostname or target.strip("/")
            result.info.append(f"Scanning host: {hostname}")

            open_ports = []
            ports_to_scan = kwargs.get("ports", list(COMMON_PORTS.keys()))

            for port in ports_to_scan:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(1.5)
                    code = s.connect_ex((hostname, port))
                    s.close()
                    if code == 0:
                        service = COMMON_PORTS.get(port, "Unknown")
                        open_ports.append((port, service))
                        sev = "high" if port in HIGH_RISK_PORTS else "medium" if port not in (80, 443, 22, 8080) else "low"
                        if port in HIGH_RISK_PORTS:
                            result.findings.append(Finding(
                                name=f"High-Risk Port Open: {port}/{service}",
                                severity=sev,
                                description=f"Port {port} ({service}) is open. This is a high-risk service often targeted by attackers.",
                                remediation=f"Close port {port} if not needed. Restrict access via firewall.",
                                cvss_score=8.1, cve="",
                                evidence=f"Open port: {port}/{service}",
                                url=target, category="network", plugin=self.name,
                            ))
                        else:
                            result.info.append(f"Port {port}/{service} is open")
                except:
                    pass

            if not open_ports:
                result.info.append("No common ports found open (scan may be blocked)")

        except Exception as e:
            result.error = str(e)

        result.end_time = time.time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
