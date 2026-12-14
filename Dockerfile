# syntax=docker/dockerfile:1
# Dockerfile durci : multi-stage + Distroless + non-root

# ---- Étape 1 : BUILDER (installe les dépendances, ne part pas en production) ----
FROM debian:trixie-slim AS builder
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pytest pip

# ---- Étape 2 : RUNTIME (Distroless : pas de shell, pas d'apt, pas de curl/wget/nc) ----
FROM gcr.io/distroless/python3-debian13:nonroot
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/opt/venv/bin:/usr/bin"
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=nonroot:nonroot app ./app
USER nonroot:nonroot
EXPOSE 8000
ENTRYPOINT ["/opt/venv/bin/python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]