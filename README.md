# AI-VAPT Tool

AI-Powered Vulnerability Assessment & Penetration Testing Tool for identifying potential security weaknesses. Findings are heuristic indicators and must be validated; the tool does not claim that a detected port or pattern proves a specific CVE.

## Quick Start

Install the core package and optional scanner/report dependencies:

```bash
python -m pip install -e '.[scan,report]'
```

For development and tests, use `python -m pip install -e '.[scan,report,dev]'`.

**Authorization and scope:** Only scan systems you own or have explicit written permission to assess. Define an approved target scope before scanning. Network and cloud checks can generate traffic or touch sensitive infrastructure.

The API binds to `127.0.0.1` by default. Set `VAPT_HOST` explicitly when remote access is required, and configure `security.cors_origins` to exact trusted browser origins.
```bash
# Install dependencies
pip install fastapi uvicorn pyyaml celery requests beautifulsoup4 weasyprint

# Run a web vulnerability scan (auto-generates reports)
python3 vapt_tool.py scan https://target.com --type web -o ./reports
```

## Commands

| Command | Description |
|---------|-------------|
| `server` | Start the API server |
| `scan <target> --type <web|network|api|cloud>` | Run an authorized vulnerability assessment |
| `agent generate-env --seed <seed>` | Generate random environment block |
| `agent parse-env [file]` | Parse environment details |
| `agent random-scan --count N --type <type>` | Generate random CVE data |
| `report html <input> -o <output>` | Generate HTML report |
| `train <data> --output-dir <dir>` | Train AI models |

## Scan Types
- **web**: Security headers and heuristic XSS/SQL injection indicators
- **network**: Open service ports requiring version/configuration validation
- **api**: Missing headers, credential exposure
- **cloud**: Public-storage and metadata exposure indicators

## Output
After each scan, generates: `scan_<type>_<target>.json`, `scan_<type>_<target>.html`, `scan_<type>_<target>.pdf`

Use `--no-report` to skip report generation.