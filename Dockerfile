# syntax=docker/dockerfile:1
# Imagen única para ambas versiones de la app:
#   docker build --build-arg APP_VERSION=corregida  -t tiendasegura:corregida  .
#   docker build --build-arg APP_VERSION=vulnerable -t tiendasegura:vulnerable .
FROM python:3.15-slim AS base

ARG APP_VERSION=corregida
ENV APP_VERSION=${APP_VERSION} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# ping se necesita solo para la ruta /diagnostico
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.vulnerable.txt ./
RUN if [ "$APP_VERSION" = "vulnerable" ]; then \
        pip install -r requirements.vulnerable.txt; \
    else \
        pip install -r requirements.txt; \
    fi

COPY app.py app_vulnerable.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

# ---------------------------------------------------------------------------
# Imagen con herramientas de análisis (usada por el pipeline: bandit, pip-audit, pytest)
# ---------------------------------------------------------------------------
FROM base AS tools
RUN pip install bandit pip-audit pytest
COPY tests ./tests
# tests/conftest.py elige app.py o app_vulnerable.py según APP_VERSION
ENV DATA_DIR=/tmp/tienda_data

# ---------------------------------------------------------------------------
# Imagen final de ejecución (debe ser la ÚLTIMA etapa)
# ---------------------------------------------------------------------------
FROM base AS runtime
# Usuario sin privilegios: si la app es comprometida, el atacante no es root.
RUN useradd --system --uid 10001 --no-create-home app \
 && mkdir -p /app/data && chown -R app:app /app/data
USER app
ENV HOST=0.0.0.0 PORT=5000 DATA_DIR=/app/data
EXPOSE 5000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)" || exit 1
ENTRYPOINT ["./entrypoint.sh"]
