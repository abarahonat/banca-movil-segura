# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
COPY requirements.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --require-hashes --no-deps -r requirements.txt \
 && /opt/venv/bin/python -m pip uninstall -y pip

FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip && useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin monitor
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY --chmod=0555 app ./app
COPY --chmod=0444 reglas ./reglas
USER 10002
EXPOSE 8090
CMD ["uvicorn", "app.servicio:app", "--host", "0.0.0.0", "--port", "8090", "--no-server-header"]
