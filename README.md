# AI-VAPT Tool

AI-Powered Vulnerability Assessment & Penetration Testing Tool for identifying potential security weaknesses. Findings are heuristic indicators and must be validated; a detected port or pattern does not prove a specific CVE.

## Quick Start

Create an isolated environment and install the scanner/report extras:

```bash
./install.sh
source .venv/bin/activate
```

For development and tests, run `./install.sh --dev`.

**Authorization:** Only assess systems you own or have explicit written permission to test. Both the HTTP API and command-line scanner require an exact target allowlist before running a scan. An empty allowlist denies all real scans.

## API security configuration

Set a high-entropy API token and an explicit comma-separated allowlist before starting the API:

```bash
export VAPT_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export VAPT_SCAN_ALLOWED_TARGETS="app.example.com,192.0.2.10,approved-storage-bucket"
export VAPT_API_RATE_LIMIT=60
python vapt_tool.py server
```

Alternatively, configure `security.scan_allowed_targets` as a YAML list in `vapt_config.yaml`. The environment variable overrides the YAML list. Entries are exact hostnames, IP addresses, or cloud bucket identifiers; wildcard and suffix matching are deliberately unsupported. The same configuration is enforced by `vapt_tool.py scan` and the legacy `python -m src.main scan` entry point. Web/API targets must be HTTP(S) URLs, network targets must be single IP addresses, and cloud targets may be an S3 bucket identifier or HTTP(S) URL.

The API binds to `127.0.0.1` by default. Configure `security.cors_origins` with exact trusted browser origins if browser access is needed. Do not expose the service directly to the internet; use the reviewed TLS reverse-proxy template in `deployment/nginx-vapt.conf`.

All POST endpoints are rate-limited per client IP (default 60 requests/minute, configurable with `VAPT_API_RATE_LIMIT`). By default, the limiter is in-memory and per process. For shared enforcement across workers/hosts, install `python -m pip install -e ".[api-redis]"` and set `VAPT_RATE_LIMIT_REDIS_URL=redis://...`; the Redis Lua increment/expiry is atomic and requests fail closed with HTTP 503 if Redis is unavailable. Keep Redis private and use authentication/TLS as appropriate. The Nginx template remains an additional gateway-level limit.

Example authorized scan request:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Authorization: Bearer $VAPT_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"https://app.example.com","type":"web"}'
```

## Version-specific vulnerability intelligence

The API exposes an authenticated OSV.dev lookup for an explicitly supplied package ecosystem, package name, and exact version. It does not infer versions from ports or scan remote hosts:

```bash
curl -X POST http://127.0.0.1:8000/intel/osv/query \
  -H "Authorization: Bearer $VAPT_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ecosystem":"PyPI","name":"requests","version":"2.31.0"}'
```

The response includes OSV advisory IDs and CVE aliases when present. `POST /intel/osv/sbom` also accepts CycloneDX or SPDX JSON and batch-checks up to 500 versioned components with supported Package URLs (PURLs); uploads are limited to 1 MiB. Missing-version or unsupported-PURL entries are skipped and counted. OSV data is an enrichment signal, not a definitive determination that a deployed artifact is exploitable. Verify package provenance, vendor advisories, patched versions, backports, and runtime inventory before assigning severity or remediation.

## Production deployment templates

The repository includes:
- `deployment/nginx-http-rate-limit.conf`: shared Nginx request-zone directive; include it from the global `http` context before enabling the server block.
- `deployment/vapt-tool.service`: systemd unit with a dedicated non-root `vapt` account, filesystem protections, and loopback binding.
- `deployment/vapt.env.example`: secret and target-scope environment template.
- `deployment/nginx-vapt.conf`: TLS reverse proxy and gateway request throttling.

These are templates, not an automatic deployment. Before enabling them, install the project under `/opt/vapt-tool`, create the `vapt` service account and writable state/log directories, install the environment file as root-owned mode `0640`, replace the example hostname/certificate paths, and configure the Nginx `limit_req_zone` directive in its global `http` context. Review OS-specific systemd restrictions and test the proxy configuration before exposing the service. Do not commit real tokens or certificates.

## Commands

| Command | Description |
|---------|-------------|
| `server` | Start the API server |
| `scan <target> --type <web|network|api|cloud>` | Run a locally authorized vulnerability assessment |
| `agent generate-env --seed <seed>` | Generate a synthetic environment block |
| `agent parse-env [file]` | Parse environment details |
| `agent random-scan --count N --type <type>` | Generate synthetic demonstration findings |
| `report html <input> -o <output>` | Generate HTML report |
| `train <data> --output-dir <dir>` | Train AI models |

## API endpoints

`GET /` and `GET /health` are public status endpoints. All POST endpoints require `Authorization: Bearer $VAPT_API_TOKEN` and are rate-limited:

- `POST /scan` — requires an exact match in the configured scan allowlist.
- `POST /intel/osv/query` — exact package ecosystem/name/version lookup in OSV.dev.
- `POST /intel/osv/sbom` — bounded CycloneDX/SPDX JSON inventory analysis using OSV batch queries.
- `POST /agent/random-scan` — returns synthetic data only; does not scan a target.
- `POST /agent/env-details/parse`
- `POST /agent/env-details/generate`
- `POST /reports/html`

## Scan types

- **web**: Security headers and heuristic XSS/SQL injection indicators.
- **network**: Open service ports requiring product-version/configuration validation.
- **api**: Missing headers and possible credential exposure.
- **cloud**: Public-storage and metadata exposure indicators.

Findings are heuristic; manually validate severity and exploitability. Synthetic agent output is not evidence of a real vulnerability.

## Development checks

```bash
python -m pip install -e ".[dev]"
python -m pip check
python -m pip install pip-audit
pip-audit --strict
python -m compileall -q vapt_tool.py src tests
python -m pytest -q
bash -n install.sh
```

Python 3.11 or newer is required. Python 3.10 support was dropped because the patched Pillow release required to address the reported image-processing advisories no longer supports Python 3.10. CI runs the supported matrix on Python 3.11 and 3.12 and audits the installed feature set with pip-audit. No live target is contacted by the scanner regression suite.
