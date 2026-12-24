# AI-VAPT Tool

AI-Powered Vulnerability Assessment & Penetration Testing Tool for identifying potential security weaknesses. Findings are heuristic indicators and must be validated; a detected port or pattern does not prove a specific CVE.

## Quick Start

Create an isolated environment and install the scanner/report extras:

```bash
./install.sh
source .venv/bin/activate
```

For development and tests, run `./install.sh --dev`.

**Authorization:** Only assess systems you own or have explicit written permission to test. The HTTP API requires a bearer token and an exact target allowlist before it will run scans. The command-line scanner remains a local operator workflow; verify authorization and scope before using it.

## API security configuration

Set a high-entropy API token and an explicit comma-separated allowlist before starting the API:

```bash
export VAPT_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export VAPT_SCAN_ALLOWED_TARGETS="app.example.com,192.0.2.10,approved-storage-bucket"
python vapt_tool.py server
```

Alternatively, configure `security.scan_allowed_targets` as a YAML list in `vapt_config.yaml`. The environment variable overrides the YAML list. Entries are exact hostnames, IP addresses, or cloud bucket identifiers; wildcard and suffix matching are deliberately unsupported. Web/API targets must be HTTP(S) URLs, network targets must be single IP addresses, and cloud targets may be an S3 bucket identifier or HTTP(S) URL.

The API binds to `127.0.0.1` by default. Configure `security.cors_origins` with exact trusted browser origins if browser access is needed. Do not expose the service directly to the internet; use a reviewed TLS reverse proxy and secret manager.

Example authorized scan request:

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Authorization: Bearer $VAPT_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"https://app.example.com","type":"web"}'
```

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

`GET /` and `GET /health` are public status endpoints. All POST endpoints require `Authorization: Bearer $VAPT_API_TOKEN`:

- `POST /scan` — requires an exact match in the configured scan allowlist.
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
python -m compileall -q vapt_tool.py src tests
python -m pytest -q
bash -n install.sh
```

CI runs these checks on pushes and pull requests.
