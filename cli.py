#!/usr/bin/env python3
import argparse
import json
import sys
import time
import warnings
from datetime import datetime
from pathlib import Path

import urllib3
warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", category=UserWarning, module="urllib3")

if not getattr(sys, 'frozen', False):
    sys.path.insert(0, str(Path(__file__).parent))

from core.scanner import ScannerEngine
from core.report import ReportGenerator

BANNER = """
+==================================================+
|        WebSecure Auditor v2.0.0 -- CLI           |
|    Web Application Security Audit Framework      |
+==================================================+
"""

def print_finding(f, i):
    sev_colors = {"critical": 91, "high": 93, "medium": 93, "low": 94, "info": 96}
    color = sev_colors.get(f.severity.lower(), 0)
    sev_str = f"[{f.severity.upper():>8}]"
    if color:
        sev_str = f"\033[{color}m{sev_str}\033[0m"
    print(f"  {i+1}. {sev_str} {f.name}")
    print(f"       URL: {f.url or 'N/A'}")
    print(f"       Desc: {f.description[:120]}")
    if f.cve:
        print(f"       CVE: {f.cve} (CVSS: {getattr(f, 'cvss', getattr(f, 'cvss_score', 'N/A'))})")
    if f.evidence:
        print(f"       Evidence: {f.evidence[:120]}")
    print()

def main():
    parser = argparse.ArgumentParser(
        description="WebSecure Auditor — Web Application Security Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py https://example.com
  python cli.py https://example.com --plugins security_headers,ssl_scanner
  python cli.py https://example.com --format html --output report.html
  python cli.py https://example.com --verbose
        """
    )
    parser.add_argument("target", help="Target URL to scan")
    parser.add_argument("--plugins", "-p", help="Comma-separated plugin names")
    parser.add_argument("--format", "-f", choices=["json", "html", "table"], default="table")
    parser.add_argument("--output", "-o", help="Output file path")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--list-plugins", "-l", action="store_true", help="List available plugins")

    args = parser.parse_args()

    print(BANNER)

    scanner = ScannerEngine()

    if args.list_plugins:
        print("Available Plugins:")
        print("=" * 60)
        for p in scanner.plugin_manager.list_plugins():
            print(f"  {p['name']:<25} v{p['version']:<8} [{p['category']}]")
            print(f"  {'':25}{p['description']}")
            print()
        return

    target = args.target
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    plugins = args.plugins.split(",") if args.plugins else None

    print(f"  Target:   {target}")
    print(f"  Plugins:  {', '.join(plugins) if plugins else 'ALL (' + str(len(scanner.plugin_manager.plugins)) + ')'}")
    print(f"  Started:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)
    print()

    def on_progress(_job, value, message):
        bar_len = 40
        filled = int(bar_len * value)
        bar = "#" * filled + "-" * (bar_len - filled)
        sys.stdout.write(f"\r  [{bar}] {value*100:5.1f}%  {message:<50}")
        sys.stdout.flush()

    job = scanner.create_job(target, plugins)
    scanner.run_job(job, progress_callback=on_progress)
    print("\n")

    summary = scanner.summarize(job.results)
    security_score = scanner.calculate_security_score(summary)

    print("=" * 60)
    print(f"  Scan Complete — Security Score: {security_score}/100")
    print(f"  Duration: {job.duration_ms:.0f}ms")
    print(f"  Plugins:  {summary['plugins_run']}")
    print(f"  Findings: {summary['total_findings']}")
    print(f"    Critical: {summary['critical']}  High: {summary['high']}  "
          f"Medium: {summary['medium']}  Low: {summary['low']}  Info: {summary['info']}")
    print("=" * 60)

    if summary["findings"]:
        print(f"\n  {'='*56}")
        print(f"  FINDINGS ({summary['total_findings']} total)")
        print(f"  {'='*56}\n")
        for i, f_data in enumerate(summary["findings"]):
            f = type('obj', (object,), f_data)()
            print_finding(f, i)

    report_data = {
        "target": target,
        "timestamp": datetime.utcnow().isoformat(),
        "duration_ms": job.duration_ms,
        "status": job.status,
        "security_score": security_score,
        "summary": summary,
        "findings": summary["findings"],
    }

    reporter = ReportGenerator()
    if args.format == "json":
        path = reporter.generate_json(report_data, args.output)
    elif args.format == "html":
        path = reporter.generate_html(report_data, args.output)
    else:
        print(f"\n  Security Score: {security_score}/100")
        print(f"  {'Severity':<12} {'Count':<8}")
        print(f"  {'-'*20}")
        for sev in ["critical", "high", "medium", "low", "info"]:
            print(f"  {sev:<12} {summary.get(sev, 0):<8}")
        path = None

    if path:
        print(f"\n  Report saved: {path}")
    print()

if __name__ == "__main__":
    main()
