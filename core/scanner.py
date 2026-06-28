import hashlib
import json
import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from threading import Lock
from typing import Callable, Optional

from core.plugin_manager import PluginManager
from plugins.base import ScanResult, Finding

logger = logging.getLogger(__name__)

class ScanJob:
    def __init__(self, target: str, plugins: list = None, config: dict = None):
        self.target = target
        self.plugins = plugins
        self.config = config or {}
        self.scan_id = hashlib.sha256(
            f"{target}:{time.time()}:{uuid.uuid4()}".encode()
        ).hexdigest()[:16]
        self.status = "pending"
        self.progress = 0.0
        self.results = []
        self.errors = []
        self.start_time = 0.0
        self.end_time = 0.0
        self.duration_ms = 0.0
        self._on_progress: Optional[Callable] = None
        self._lock = Lock()

    def on_progress(self, callback: Callable):
        self._on_progress = callback

    def update_progress(self, value: float, message: str = ""):
        with self._lock:
            self.progress = value
        if self._on_progress:
            self._on_progress(self, value, message)

class ScannerEngine:
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.plugin_manager = PluginManager(self.config)
        self.active_jobs = {}
        self.completed_jobs = {}

    def create_job(self, target: str, plugins: list = None) -> ScanJob:
        job = ScanJob(target, plugins, self.config)
        self.active_jobs[job.scan_id] = job
        return job

    def run_job(
        self, job: ScanJob, progress_callback: Callable = None
    ) -> list:
        job.start_time = time.time()
        job.status = "running"
        job.update_progress(0.0, "Initializing scan...")

        if progress_callback:
            job.on_progress(progress_callback)

        max_threads = self.config.get("max_threads", 20)
        plugin_list = job.plugins or list(self.plugin_manager.plugins.keys())
        disabled = set(self.config.get("plugins_disabled", []))

        selected = [n for n in plugin_list
                    if n not in disabled
                    and self.plugin_manager.get_plugin(n) is not None]
        total = len(selected)

        if total == 0:
            job.status = "completed"
            job.end_time = time.time()
            job.duration_ms = (job.end_time - job.start_time) * 1000
            job.update_progress(1.0, "No plugins to run")
            self.completed_jobs[job.scan_id] = job
            self.active_jobs.pop(job.scan_id, None)
            return []

        job.update_progress(0.05, f"Loaded {total} plugins")

        with ThreadPoolExecutor(max_workers=min(max_threads, total)) as executor:
            futures = {}
            for i, name in enumerate(selected):
                plugin = self.plugin_manager.get_plugin(name)
                future = executor.submit(
                    self._run_plugin_safe, plugin, job.target, job.scan_id
                )
                futures[future] = (name, i)

            completed = 0
            for future in as_completed(futures):
                name, idx = futures[future]
                try:
                    result = future.result()
                    if result:
                        job.results.append(result)
                except Exception as e:
                    job.errors.append(f"{name}: {e}")
                completed += 1
                pct = 0.05 + 0.9 * (completed / total)
                job.update_progress(pct, f"Completed {completed}/{total}: {name}")

        job.end_time = time.time()
        job.duration_ms = (job.end_time - job.start_time) * 1000
        job.status = "completed"
        job.update_progress(1.0, f"Scan complete ({len(job.results)} plugins)")

        self.completed_jobs[job.scan_id] = job
        self.active_jobs.pop(job.scan_id, None)
        return job.results

    def _run_plugin_safe(self, plugin, target: str, scan_id: str) -> Optional[ScanResult]:
        try:
            result = plugin.scan(target, scan_id=scan_id)
            return result
        except Exception as e:
            logger.error(f"Plugin {plugin.name} failed: {e}")
            return None

    def get_job(self, scan_id: str) -> Optional[ScanJob]:
        return self.active_jobs.get(scan_id) or self.completed_jobs.get(scan_id)

    def summarize(self, results: list) -> dict:
        summary = {
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "categories": {},
            "plugins_run": len(results),
            "findings": [],
        }
        for result in results:
            if not result:
                continue
            for finding in result.findings:
                severity = finding.severity.lower()
                summary["total_findings"] += 1
                if severity in summary:
                    summary[severity] += 1
                cat = finding.category or "general"
                summary["categories"][cat] = summary["categories"].get(cat, 0) + 1
                summary["findings"].append({
                    "name": finding.name,
                    "severity": finding.severity,
                    "description": finding.description[:200],
                    "remediation": finding.remediation[:200],
                    "cvss": finding.cvss_score,
                    "cve": finding.cve,
                    "url": finding.url,
                    "evidence": finding.evidence[:200],
                    "category": finding.category,
                    "plugin": finding.plugin,
                })
            summary["info"] += len(result.info)
        return summary

    def calculate_security_score(self, summary: dict) -> int:
        weights = {"critical": 25, "high": 12, "medium": 6, "low": 3, "info": 1}
        deductions = 0
        for sev, w in weights.items():
            deductions += summary.get(sev, 0) * w
        score = max(20, min(100, 100 - deductions))
        cat_penalty = len(summary.get("categories", {})) * 2
        score -= cat_penalty
        return max(0, score)
