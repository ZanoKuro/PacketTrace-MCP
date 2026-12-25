FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PACKETTRACE_EVIDENCE_DIR=/app/evidence \
    PACKETTRACE_QUARANTINE_DIR=/app/quarantine \
    PACKETTRACE_AUDIT_LOG=/app/quarantine/audit_log.jsonl

RUN apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /usr/sbin/nologin forensic

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && mkdir -p /app/evidence /app/quarantine \
    && chown -R forensic:forensic /app

USER forensic

ENTRYPOINT ["packettrace-mcp"]
