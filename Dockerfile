FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AEGIS_POLICIES_PATH=/app/config/policies.yaml \
    AEGIS_LEDGER_PATH=/app/data/demo_firewall.db \
    AEGIS_FIREWALL_CONTEXT_KEY_PATH=/app/keys/firewall_context_private.pem

RUN groupadd -g 10001 appuser \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin appuser

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && mkdir -p /app/data /app/keys \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8081

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/health', timeout=2)"]

CMD ["aegis-firewall-console", "--host", "0.0.0.0", "--port", "8081", "--demo"]
