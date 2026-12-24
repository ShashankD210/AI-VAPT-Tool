# VAPT Tool - Development Notes

## Configuration

- Local config: `vapt_config.yaml` (auto-detected).
- Default system config: `/opt/vapt-tool/config/config.yaml`.
- Override: `VAPT_CONFIG`.
- API bearer secret: set `VAPT_API_TOKEN` in the process environment.
- Scan scope: set `VAPT_SCAN_ALLOWED_TARGETS` as a comma-separated list, or configure `security.scan_allowed_targets` as a YAML list. Environment variable takes precedence.
- Scope matching is exact; wildcards and suffix matching are not supported.

## Test Commands

```bash
python3 -m compileall -q vapt_tool.py src tests
python3 -m pytest -q
bash -n install.sh
python3 vapt_tool.py --help
python3 vapt_tool.py --version
```

## Dependencies

- Core: `fastapi`, `uvicorn[standard]`, `pyyaml`.
- Scanner extras: `requests`, `python-nmap`, `scapy`, BeautifulSoup and lxml.
- Test extras: `pytest`, `pytest-cov`, `httpx`.

Install with `./install.sh`; use `./install.sh --dev` for development dependencies. The installer only creates a Python virtual environment and installs the package. It does not install OS services, alter firewall rules, create databases, or run as root.

## Server Mode

```bash
export VAPT_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export VAPT_SCAN_ALLOWED_TARGETS="app.example.com,192.0.2.10,approved-bucket"
python3 vapt_tool.py server
```

The server binds to `127.0.0.1` by default. Use an independently reviewed TLS reverse proxy and service manager for remote/production deployments. Configure CORS with exact trusted origins.

## API Endpoints

- Public: `GET /`, `GET /health`.
- Bearer token required: `POST /scan`, `POST /agent/random-scan`, `POST /agent/env-details/parse`, `POST /agent/env-details/generate`, `POST /reports/html`.
- `POST /scan` additionally requires the target to match the exact allowlist.
- Web/API scan targets must be HTTP(S) URLs; network targets must be single IP addresses; cloud targets may be bucket identifiers or HTTP(S) URLs.
- Random scan endpoint returns synthetic demonstration output and does not scan a real target.

## Usage Guide

The CLI supports local scans for web, network, API, and cloud target types. Only scan systems for which written authorization exists and keep the target list within the approved engagement scope. Validate heuristic findings manually; an open port or pattern match alone does not prove a CVE.

```bash
python3 vapt_tool.py scan https://app.example.com --type web --no-report
python3 vapt_tool.py agent generate-env --seed test
python3 vapt_tool.py agent parse-env scan_results.txt
python3 vapt_tool.py agent random-scan --seed test --count 5 --type web
python3 vapt_tool.py report html scan_results.json -o report.html
```

CI runs Python compilation, pytest, and installer shell syntax checks on pushes and pull requests.
