# VAPT Tool - Development Notes

## Configuration

- Local config: `vapt_config.yaml` (auto-detected).
- Default system config: `/opt/vapt-tool/config/config.yaml`.
- Override: `VAPT_CONFIG`.
- API bearer secret: set `VAPT_API_TOKEN` in the process environment; at least 32 characters.
- Scan scope: set `VAPT_SCAN_ALLOWED_TARGETS` as a comma-separated list, or configure `security.scan_allowed_targets` as a YAML list. Environment variable takes precedence.
- Scope matching is exact; wildcards and suffix matching are not supported. `VAPT_SCAN_ALLOWED_TARGETS` overrides YAML for both API and CLI.
- API POST rate: `VAPT_API_RATE_LIMIT`, default 60 requests/minute. Optional `VAPT_RATE_LIMIT_REDIS_URL` enables atomic shared Redis limits across workers/hosts; install the `api-redis` extra. Redis failure is fail-closed (503). Without it, limits are per-process; keep the Nginx gateway limit enabled.

## Test Commands

```bash
python3 -m pip install -e ".[dev]"
python3 -m pip check
python3 -m compileall -q vapt_tool.py src tests
python3 -m pytest -q
bash -n install.sh
python3 vapt_tool.py --help
python3 vapt_tool.py --version
```

## Dependencies

- Core: `fastapi`, `uvicorn[standard]`, `pyyaml`.
- Scanner extras: `requests`, `python-nmap`, `scapy`, BeautifulSoup and lxml.
- Test extras: `pytest`, `pytest-cov`, `httpx`, `requests`.
- OSV lookup uses the Python standard library and the fixed HTTPS OSV.dev query endpoint.

Install with `./install.sh`; use `./install.sh --dev` for development dependencies. The installer only creates a Python virtual environment and installs the package. It does not install OS services, alter firewall rules, create databases, or run as root.

## API and vulnerability intelligence

- Public: `GET /`, `GET /health`.
- Bearer token required: `POST /scan`, `POST /intel/osv/query`, `POST /intel/osv/sbom`, `POST /agent/random-scan`, `POST /agent/env-details/parse`, `POST /agent/env-details/generate`, `POST /reports/html`.
- `POST /scan` and both CLI scan entry points require the target to match the same exact allowlist. Empty scope denies scans.
- `POST /intel/osv/query` requires exact `ecosystem`, `name`, and `version` fields. `POST /intel/osv/sbom` accepts CycloneDX/SPDX JSON (max 1 MiB, 500 components) and checks supported versioned PURLs through OSV batch API. OSV results are advisory matches, not proof of exploitability or an automated CVE severity verdict.
- Web/API scan targets must be HTTP(S) URLs; network targets must be single IP addresses; cloud targets may be bucket identifiers or HTTP(S) URLs.
- Random scan endpoint returns synthetic demonstration output and does not scan a real target.

## Production templates

- `deployment/vapt-tool.service`: non-root systemd service, loopback listener, filesystem restrictions.
- `deployment/vapt.env.example`: secret and target allowlist template.
- `deployment/nginx-vapt.conf`: TLS reverse proxy and gateway request limiting.
- `deployment/nginx-http-rate-limit.conf`: include from Nginx's global `http` context to declare the shared `limit_req_zone`.

Templates require local review, correct ownership/permissions, real certificates, and a controlled deployment. The in-process limiter is not shared across workers or hosts; rely on the reverse proxy/WAF or shared storage for an enforceable production limit.

## Usage Guide

Only scan systems for which written authorization exists and keep the target list within the approved engagement scope. Validate heuristic findings manually; an open port or pattern match alone does not prove a CVE.

```bash
python3 vapt_tool.py scan https://app.example.com --type web --no-report
python3 vapt_tool.py agent generate-env --seed test
python3 vapt_tool.py agent parse-env scan_results.txt
python3 vapt_tool.py agent random-scan --seed test --count 5 --type web
python3 vapt_tool.py report html scan_results.json -o report.html
```

CI runs compilation, dependency checks, unit tests, and mocked HTTP scanner tests on Python 3.11 and 3.12.
