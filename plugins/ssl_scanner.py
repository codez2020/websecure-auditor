import socket
import ssl
import time
from urllib.parse import urlparse

import requests
from plugins.base import BasePlugin, ScanResult, Finding

WEAK_CIPHERS = [
    "RC4", "DES", "3DES", "MD5", "SHA1", "EXPORT", "NULL", "ANON", "aNULL",
    "eNULL", "LOW", "SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1",
]

STRONG_CIPHERS_PREFIX = ["TLS_AES_", "TLS_CHACHA20_", "ECDHE", "DHE"]

class SSLScannerPlugin(BasePlugin):
    name = "ssl_scanner"
    description = "SSL/TLS configuration and cipher strength analyzer"
    version = "2.0.0"
    category = "encryption"

    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        result = ScanResult(plugin_name=self.name, plugin_version=self.version, target=target, scan_id=scan_id)
        result.start_time = time.time()
        parsed = urlparse(target)
        hostname = parsed.hostname or target.strip("/")
        port = parsed.port or 443

        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        try:
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    version = ssock.version()
                    cipher = ssock.cipher()

                    result.info.append(f"TLS Version: {version}")
                    result.info.append(f"Cipher: {cipher[0]} ({cipher[1]} bits)")

                    if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                        result.findings.append(Finding(
                            name=f"Outdated {version}",
                            severity="high",
                            description=f"Server supports {version} which has known vulnerabilities.",
                            remediation=f"Disable {version} and enable TLS 1.2+.",
                            cvss_score=7.5, cve="CVE-2016-2183",
                            evidence=f"Negotiated: {version}",
                            url=target, category="encryption", plugin=self.name,
                        ))

                    cipher_name = cipher[0].upper()
                    if any(w in cipher_name for w in ["RC4", "DES", "MD5", "EXPORT", "NULL"]):
                        result.findings.append(Finding(
                            name=f"Weak cipher: {cipher[0]}",
                            severity="high",
                            description=f"Server uses weak cipher: {cipher[0]}.",
                            remediation="Disable weak ciphers, enable AEAD ciphers.",
                            cvss_score=7.5, cve="CVE-2016-2183",
                            evidence=f"Cipher: {cipher[0]}",
                            url=target, category="encryption", plugin=self.name,
                        ))

                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    subject = dict(x[0] for x in cert.get("subject", []))
                    result.info.append(f"Issuer: {issuer.get('organizationName', 'Unknown')}")
                    result.info.append(f"Subject: {subject.get('commonName', 'Unknown')}")

                    from datetime import datetime
                    not_after = cert.get("notAfter", "")
                    try:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_left = (expiry - datetime.utcnow()).days
                        if days_left < 0:
                            result.findings.append(Finding(
                                name="SSL Certificate Expired",
                                severity="critical",
                                description=f"Certificate expired {abs(days_left)} days ago.",
                                remediation="Renew the SSL certificate immediately.",
                                cvss_score=9.1, cve="",
                                evidence=f"Expired: {not_after}",
                                url=target, category="encryption", plugin=self.name,
                            ))
                        elif days_left < 30:
                            result.findings.append(Finding(
                                name="SSL Certificate Expiring Soon",
                                severity="medium",
                                description=f"Certificate expires in {days_left} days.",
                                remediation="Renew the certificate before expiry.",
                                cvss_score=5.8, cve="",
                                evidence=f"Expires: {not_after} ({days_left} days)",
                                url=target, category="encryption", plugin=self.name,
                            ))
                    except: pass

        except ssl.SSLCertVerificationError as e:
            result.findings.append(Finding(
                name="SSL Certificate Verification Failed",
                severity="critical",
                description=f"SSL certificate verification failed: {e}",
                remediation="Replace or fix the SSL certificate chain.",
                cvss_score=9.1, cve="",
                evidence=str(e), url=target, category="encryption", plugin=self.name,
            ))
        except socket.timeout:
            result.error = "Connection timed out"
        except Exception as e:
            result.error = f"SSL scan error: {e}"

        result.end_time = time.time()
        result.duration_ms = (result.end_time - result.start_time) * 1000
        return result
