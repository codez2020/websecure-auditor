import abc
import time
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

@dataclass
class Finding:
    name: str
    severity: str
    description: str
    remediation: str
    cvss_score: float = 0.0
    cve: Optional[str] = None
    evidence: str = ""
    url: str = ""
    category: str = "general"
    plugin: str = ""

@dataclass
class ScanResult:
    plugin_name: str
    plugin_version: str
    target: str
    start_time: float = 0.0
    end_time: float = 0.0
    duration_ms: float = 0.0
    findings: list = field(default_factory=list)
    info: list = field(default_factory=list)
    error: Optional[str] = None
    scan_id: str = ""

class BasePlugin(abc.ABC):
    name: str = "base"
    description: str = ""
    version: str = "1.0.0"
    category: str = "general"
    requires_network: bool = True

    def __init__(self, config: dict = None):
        self.config = config or {}

    @abc.abstractmethod
    def scan(self, target: str, scan_id: str = "", **kwargs) -> ScanResult:
        pass

    def pre_scan(self, target: str) -> bool:
        return True

    def post_scan(self, result: ScanResult) -> ScanResult:
        return result

    def log_info(self, msg: str):
        logger.info(f"[{self.name}] {msg}")

    def log_error(self, msg: str):
        logger.error(f"[{self.name}] {msg}")

    def make_request(self, session, url, **kwargs):
        kwargs.setdefault("timeout", self.config.get("request_timeout", 15))
        kwargs.setdefault("allow_redirects", True)
        kwargs.setdefault("headers", {})
        kwargs["headers"].setdefault("User-Agent",
            self.config.get("user_agent", "WebSecureAuditor/2.0"))
        kwargs.setdefault("verify", self.config.get("verify_ssl", True))
        return session.get(url, **kwargs)
