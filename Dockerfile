FROM python@sha256:d50fb7611f86d04a3b0471b46d7557818d88983fc3136726336b2a4c657aa30b

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    SENTINEL_ENV=lab \
    SENTINEL_DATABASE_URL=sqlite:////app/runtime/governance.db \
    SENTINEL_IDENTITY_DATABASE_URL=sqlite:////app/runtime/identity.db \
    SENTINEL_RUNTIME_ROOT=/app/runtime \
    SENTINEL_EVIDENCE_DIR=/app/runtime/evidence \
    SENTINEL_AUDIT_DIR=/app/runtime/audit-archive \
    SENTINEL_OUTBOX_DIR=/app/runtime/outbox

WORKDIR /app

COPY requirements-hashed.txt /app/requirements-hashed.txt
RUN python -m pip install --no-cache-dir --only-binary :all: --upgrade pip==26.1.2 \
    && python -m pip install --no-cache-dir --only-binary :all: --require-hashes --requirement /app/requirements-hashed.txt \
    && addgroup --system --gid 10001 sentinel \
    && adduser --system --uid 10001 --gid 10001 --home /nonexistent sentinel

COPY sentinelgrc /app/sentinelgrc
COPY migrations/postgresql/001_canonical_governance.sql migrations/postgresql/002_runtime_delivery.sql migrations/postgresql/003_evidence_objects.sql /app/migrations/postgresql/
COPY migrations/postgresql/004_immutable_audit_exports.sql migrations/postgresql/005_service_bus_outbox.sql /app/migrations/postgresql/

RUN mkdir -p /app/runtime/evidence /app/runtime/audit-archive /app/runtime/outbox \
    && chown -R sentinel:sentinel /app/runtime

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).read()"]

CMD ["gunicorn", "--bind=0.0.0.0:8080", "--workers=1", "--threads=4", "--timeout=30", "--worker-tmp-dir=/tmp", "--access-logfile=-", "--error-logfile=-", "sentinelgrc.runtime_app:application"]
