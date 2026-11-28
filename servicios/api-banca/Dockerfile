# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps -r requirements.txt \
 && /opt/venv/bin/python -m pip uninstall -y pip

FROM python:3.12-slim AS segura
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/opt/venv/bin:$PATH DB_PATH=/data/banca.db EVENTOS_PATH=/eventos/eventos-api.jsonl
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip \
 && groupadd --system --gid 10001 api && useradd --system --uid 10001 --gid api --no-create-home --shell /usr/sbin/nologin api \
 && mkdir -p /data /eventos && chown api:api /data /eventos
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY --chown=root:root --chmod=0555 app ./app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/salud').status == 200 else 1)"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "*"]

# Variante de laboratorio (solo para reproducir H-01..H-03 en CI; nunca se publica).
FROM segura AS lab
COPY --chown=root:root --chmod=0555 lab_vulnerable ./lab_vulnerable
CMD ["uvicorn", "lab_vulnerable.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "*"]
