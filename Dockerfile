# Multi-purpose runtime image; scans remain constrained by the explicit target allowlist.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VAPT_HOST=0.0.0.0 \
    VAPT_PORT=8000

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY vapt_tool.py ./

RUN python -m pip install --no-cache-dir --upgrade pip 'setuptools>=84.1.0' \
    && python -m pip install --no-cache-dir ".[scan,api-redis]" \
    && useradd --system --uid 10001 --create-home vapt \
    && chown -R vapt:vapt /app

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1
CMD ["vapt", "server"]
