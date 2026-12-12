FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends gcc curl && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# Download the OPA binary — TARGETARCH is set by Docker Buildx (amd64 or arm64)
ARG OPA_VERSION=0.68.0
ARG TARGETARCH=amd64
RUN curl -fsSL "https://openpolicyagent.org/downloads/v${OPA_VERSION}/opa_linux_${TARGETARCH}_static" \
    -o /usr/local/bin/opa && chmod +x /usr/local/bin/opa

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PATH=/opt/venv/bin:$PATH
ENV PYTHONPATH=/app

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /usr/local/bin/opa /usr/local/bin/opa

WORKDIR /app

COPY backend/app ./app
COPY backend/models ./models
COPY backend/policies ./policies
COPY backend/scripts ./scripts
COPY frontend ./frontend

EXPOSE 8000

# ECS waits for this to pass before deregistering the old task from the ALB,
# eliminating the window where no healthy targets are available.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
