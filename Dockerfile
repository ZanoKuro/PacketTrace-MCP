FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PACKETTRACE_EVIDENCE_DIR=/app/evidence \
    PACKETTRACE_QUARANTINE_DIR=/app/quarantine \
    PACKETTRACE_AUDIT_LOG=/app/audit/audit_log.jsonl \
    WIRESHARK_CONFIG_DIR=/tmp/wireshark-empty

RUN apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/* \
    && if [ -f /usr/bin/dumpcap ]; then chmod 0000 /usr/bin/dumpcap; fi \
    && tshark --version >/dev/null \
    && capinfos --version >/dev/null

RUN useradd --create-home --shell /usr/sbin/nologin forensic

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

# Keep application code and evidence read-only for the runtime forensic user.
# Isolate quarantine (carved untrusted artifacts) from the forensic audit trail.
RUN pip install --no-cache-dir . \
    && mkdir -p /app/evidence /app/quarantine /app/audit /tmp/wireshark-empty \
    && chown -R root:root /app \
    && chmod -R a-w /app/src /app/pyproject.toml /app/README.md \
    && chown root:forensic /app/evidence \
    && chmod 0550 /app/evidence \
    && chown forensic:forensic /app/quarantine /app/audit /tmp/wireshark-empty \
    && chmod 0700 /app/quarantine /app/audit /tmp/wireshark-empty

USER forensic

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["packettrace-mcp", "--help"]

ENTRYPOINT ["packettrace-mcp"]
