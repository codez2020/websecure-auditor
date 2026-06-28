# WebSecure Auditor v2.0.0

A modern, plugin-based web application security auditing framework with a real-time web dashboard, CLI interface, and automated report generation. Built for security researchers, penetration testers, and DevSecOps teams.

> ⚠️ **Disclaimer**: This tool is intended for authorized security testing only. Always obtain proper written permission before scanning any target.

---

## Features

- **Real-Time Web Dashboard** — Flask + SocketIO powered live scanning interface
- **Plugin-Based Architecture** — Modular security scanners that load dynamically
- **CLI Interface** — Command-line scanning with progress bars and color-coded output
- **Security Scoring** — Automated 0-100 security score calculation per target
- **Multi-Format Reports** — JSON, HTML, and table output formats
- **Concurrent Scanning** — Multi-threaded engine for fast assessments
- **SSL/TLS Analysis** — Certificate validation and cipher suite checking
- **CVSS Integration** — CVE and CVSS scoring for identified vulnerabilities

---

## Included Plugins (10+)

| Plugin | Category | Description |
|--------|----------|-------------|
| **Security Headers** | Configuration | Analyzes HTTP security headers (HSTS, CSP, XFO, etc.) |
| **SSL Scanner** | Cryptography | SSL/TLS certificate and cipher suite analysis |
| **CORS Scanner** | Configuration | CORS misconfiguration detection |
| **CSP Analyzer** | Configuration | Content Security Policy evaluation |
| **Cookie Scanner** | Session | Cookie security flags and SameSite analysis |
| **Directory Enum** | Reconnaissance | Directory and file enumeration |
| **Fingerprint** | Reconnaissance | Technology fingerprinting and version detection |
| **Port Scanner** | Network | Common port scanning with service detection |
| **SQLi Scanner** | Injection | SQL injection detection and testing |
| **XSS Scanner** | Injection | Cross-site scripting vulnerability detection |

---

## Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/codez2020/websecure-auditor.git
cd websecure-auditor

# Create virtual environment (recommended)
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Or install as package
pip install -e .
```

### Web Dashboard Mode

```bash
python app.py
```

Then open your browser at: **`https://localhost:8443`**

The dashboard provides:
- Target URL input
- Plugin selection
- Real-time scan progress
- Live findings feed via WebSocket
- Interactive results table
- Security score visualization
- Exportable HTML/JSON reports

### CLI Mode

```bash
# Basic scan (all plugins)
python cli.py https://example.com

# Specific plugins
python cli.py https://example.com --plugins security_headers,ssl_scanner

# HTML report output
python cli.py https://example.com --format html --output report.html

# JSON report output
python cli.py https://example.com --format json --output report.json

# List all available plugins
python cli.py --list-plugins

# Verbose mode
python cli.py https://example.com --verbose
```

---

## Project Structure

```
websecure-auditor/
├── app.py                      # Flask web dashboard entry point
├── cli.py                      # Command-line interface
├── main.py                     # Unified entry point
├── config.py                   # Configuration management
├── setup.py                    # Package setup
├── requirements.txt            # Python dependencies
├── run.bat                     # Windows launcher
├── run.sh                      # Linux/macOS launcher
├── build_exe.bat               # PyInstaller build script
├── WebSecureAuditor.spec       # PyInstaller spec file
│
├── api/                        # REST API & WebSocket routes
│   ├── routes.py               # API endpoints and SocketIO events
│   └── __init__.py
│
├── core/                       # Core engine modules
│   ├── scanner.py              # Scan engine & job management
│   ├── plugin_manager.py       # Plugin loader & registry
│   ├── report.py               # Report generator (JSON/HTML)
│   └── __init__.py
│
├── plugins/                    # Security scanner plugins
│   ├── base.py                 # Base plugin class
│   ├── security_headers.py     # HTTP security headers analyzer
│   ├── ssl_scanner.py          # SSL/TLS certificate scanner
│   ├── cors_scanner.py         # CORS misconfiguration detector
│   ├── csp_analyzer.py         # Content Security Policy analyzer
│   ├── cookie_scanner.py       # Cookie security analyzer
│   ├── directory_enum.py       # Directory enumeration scanner
│   ├── fingerprint.py          # Technology fingerprinting
│   ├── port_scanner.py         # Network port scanner
│   ├── sqli_scanner.py         # SQL injection detector
│   ├── xss_scanner.py          # XSS vulnerability scanner
│   └── __init__.py
│
├── static/                     # Web dashboard frontend assets
│   └── index.html              # Main dashboard UI
│
├── reports/                      # Generated scan reports (output)
│
├── build/                        # PyInstaller build artifacts
│
├── dist/                         # PyInstaller distribution
│
└── venv/                         # Virtual environment (not tracked)
```

---

## Configuration

Edit `config.py` or create a custom JSON config file:

```python
CONFIG = {
    "app_name": "WebSecure Auditor",
    "version": "2.0.0",
    "host": "0.0.0.0",
    "port": 8443,
    "debug": False,
    "max_threads": 20,
    "request_timeout": 15,
    "user_agent": "WebSecureAuditor/2.0 Security Scanner",
    "verify_ssl": True,
    "rate_limit": 0.1,
    "proxy": None,
    "auth": None,
}
```

---

## Building Executable (Optional)

```bash
# Windows
build_exe.bat

# Or manually with PyInstaller
pyinstaller WebSecureAuditor.spec
```

---

## Requirements

- Python 3.8+
- Flask 2.3+
- Flask-SocketIO 5.3+
- Requests 2.31+
- urllib3 2.0+

See `requirements.txt` for full dependency list.

---

## CLI Examples

```bash
# Scan with all plugins, table output (default)
python cli.py https://example.com

# Scan specific plugins with HTML report
python cli.py https://example.com -p security_headers,ssl_scanner -f html -o report.html

# Scan with JSON export for CI/CD integration
python cli.py https://example.com -f json -o scan-results.json

# List all available plugins with descriptions
python cli.py --list-plugins

# Verbose mode for detailed output
python cli.py https://example.com -v
```

---

## Output Formats

### Table Format (Default)
```
+==================================================+
|        WebSecure Auditor v2.0.0 -- CLI           |
|    Web Application Security Audit Framework      |
+==================================================+

  Target:   https://example.com
  Plugins:  ALL (10)
  Started:  2026-06-28 18:30:00
  ...

  Scan Complete — Security Score: 72/100
  Duration: 4500ms
  Plugins:  10
  Findings: 3
    Critical: 0  High: 1  Medium: 2  Low: 0  Info: 0
```

### JSON Format
Perfect for CI/CD pipelines and automated processing.

### HTML Format
Professional, client-ready security audit reports with:
- Executive summary
- Security score
- Detailed findings with evidence
- CVSS scoring
- Remediation recommendations

---

## Plugin Development

Create custom plugins by extending `BasePlugin`:

```python
from plugins.base import BasePlugin

class MyPlugin(BasePlugin):
    name = "my_scanner"
    version = "1.0.0"
    category = "custom"
    description = "My custom security scanner"

    def run(self, target, config):
        findings = []
        # Your scanning logic here
        return findings
```

Drop your plugin into the `plugins/` directory — it will auto-load on startup.

---

## Security Score

The security score is calculated based on:
- **Critical findings**: -30 points each
- **High findings**: -15 points each
- **Medium findings**: -8 points each
- **Low findings**: -3 points each
- **Info findings**: -1 point each

Maximum score: **100/100** (no findings)
Minimum score: **0/100** (multiple critical issues)

---

## License

See project files for license details.

---

## Author

**WebSecure Labs**

Version: 2.0.0

---

## ⚠️ Legal Notice

This tool is intended for:
- Authorized penetration testing
- Security assessments on systems you own or have permission to test
- Bug bounty programs with clear scope

**Unauthorized scanning is illegal in most jurisdictions.** Always obtain written permission before testing any system.

---
