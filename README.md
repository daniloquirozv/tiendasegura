# TiendaSegura – Evaluación Parcial 3 (OCY1102)

Proyecto DevSecOps: aplicación Flask vulnerable a propósito, su versión corregida, pipeline Jenkins + Docker, OWASP ZAP, Prometheus/Grafana y Dependabot.

**Empieza por `docs/CAPTURAS_PASO_A_PASO.md`** (qué ejecutar y qué captura tomar, en orden). `docs/GUIA_PASO_A_PASO.md` explica el porqué de cada fase.

## Contenido

| Ruta | Qué es |
|---|---|
| `app_vulnerable.py` | Código original del enunciado (solo laboratorio local) |
| `app.py` | Versión corregida (comentarios `FIX-nn`) – **entregable** |
| `requirements.vulnerable.txt` / `requirements.txt` | Dependencias originales / actualizadas |
| `Jenkinsfile` | Pipeline: build → Bandit → pip-audit → pytest → despliegue → ZAP → trazabilidad – **entregable** |
| `Dockerfile`, `entrypoint.sh`, `docker-compose.yml` | Imagen (vulnerable o corregida), app + Prometheus + Grafana |
| `monitoring/` | Reglas de alerta de Prometheus y dashboard de Grafana provisionado |
| `tests/` | 23 pruebas de seguridad (una por vulnerabilidad) |
| `scripts/simular_incidentes.py` | Genera incidentes contra tu instancia local para Grafana |
| `scripts/demo_ataques.py` | Ejecuta 14 ataques y muestra VULNERABLE/BLOQUEADO (capturas 8, 9 y 13) |
| `.github/` | `dependabot.yml` y workflow que verifica los PR de dependencias |
| `jenkins/Dockerfile` | Jenkins con cliente Docker y `docker compose` |
| `evidencias/` | Resultados reales de las pruebas antes y después de corregir |
| `docs/` | Guía paso a paso, informe de seguridad, matriz de trazabilidad |

## Uso rápido

```bash
cp .env.example .env                       # y cambia las contraseñas
APP_VERSION=corregida docker compose up -d --build
# App http://localhost:5000 · Prometheus http://localhost:9090 · Grafana http://localhost:3000
python -m pytest tests -q                  # pruebas de seguridad (pip install -r requirements.txt pytest)
```

## Qué está verificado y qué no

Verificado en el entorno de desarrollo: la aplicación corregida bajo gunicorn, las 23 pruebas (pasan con la versión corregida, 22 fallan con la vulnerable), Bandit, pip-audit, la instalación limpia de `requirements.txt` y la validez sintáctica de los YAML y JSON.

**No se pudo ejecutar allí** (no había daemon de Docker ni salida a GitHub/ghcr.io): la construcción de imágenes, Jenkins, OWASP ZAP, Prometheus y Grafana. Estos archivos están escritos siguiendo la documentación de cada herramienta, pero la primera ejecución en tu equipo puede requerir pequeños ajustes. La guía incluye la tabla de problemas frecuentes.

> ⚠️ `app_vulnerable.py` contiene fallas intencionales. Ejecútalo solo en tu equipo o en un contenedor local, nunca en Internet.
