# Matriz de trazabilidad – TiendaSegura

Relaciona cada indicador de la rúbrica con la actividad realizada, la evidencia generada y la sección del formato **EV3** donde va el pantallazo.

## 1. Rúbrica → actividad → evidencia

| Indicador (peso) | Actividad | Evidencia (archivo / pantallazo) | Sección EV3 |
|---|---|---|---|
| Codificación segura: identificar y mitigar vulnerabilidades (15 %) | Revisión manual + Bandit + pytest; 25 correcciones `FIX-nn` en `app.py` | `app.py`, `evidencias/antes|despues/`, `docs/INFORME_SEGURIDAD.md` §3 | Tareas 2 y 3 |
| Documentar revisiones y vulnerabilidades (15 %) | Registro V01–V25 con OWASP/CWE, antes/después y prueba asociada | `docs/INFORME_SEGURIDAD.md` | Tarea 4 |
| Pruebas automatizadas de seguridad (15 %) | Jenkins ejecuta Bandit, pip-audit, pytest y OWASP ZAP; reportes archivados | `Jenkinsfile`, `reportes/zap_report_*.html`, consola del build | Tareas 1, 5, 6 |
| Monitorización de producción (15 %) | Prometheus (métricas + alertas) y Grafana (dashboard provisionado); simulación de incidentes | `monitoring/`, `docker-compose.yml`, `scripts/simular_incidentes.py` | Tareas 7, 8, 9 |
| Gestión de dependencias (20 %) | Dependabot (pip, docker, actions) + pip-audit + workflow de verificación en PR | `.github/dependabot.yml`, `.github/workflows/`, `requirements*.txt` | Tareas 10, 11, 12 |
| Documentación y trazabilidad (20 %) | Este documento, informe, reportes con número de build y commit, historial de Git | `docs/`, `reportes/trazabilidad_*.txt`, commits y PR | Tareas 13 y 14 |

## 2. Controles por etapa del ciclo de vida (SDLC)

| Etapa | Control | Dónde queda registrado |
|---|---|---|
| Planificación / requisitos | Requisitos de seguridad basados en OWASP Top 10 2021 | `docs/INFORME_SEGURIDAD.md` §2 |
| Diseño | Autenticación con hash salado, autorización por rol, validación de entradas, registro de eventos | Comentarios `FIX-nn` en `app.py` |
| Codificación | Revisión de código, Bandit, `.gitignore` y `.env` fuera del repositorio (sin secretos) | Build Jenkins · `reportes/bandit_*.txt` |
| Pruebas | 23 pruebas de seguridad (pytest) + ZAP | `reportes/junit_*.xml`, `reportes/zap_report_*.html` |
| Integración / entrega | Pipeline Jenkins con *quality gate* (la versión corregida falla si hay hallazgos) | `Jenkinsfile`, historial de builds |
| Despliegue | Imagen Docker con usuario sin privilegios y `cap_drop: ALL`; Compose | `Dockerfile`, `docker-compose.yml` |
| Operación | Métricas, alertas y logs `EVENTO_SEGURIDAD` con ID de petición | Grafana, Prometheus `/alerts`, `docker logs tiendasegura` |
| Mantenimiento | Dependabot semanal + auditoría en cada PR | PR de Dependabot y checks de GitHub |

## 3. Registro de ejecuciones del pipeline (completar)

| Build | Fecha | Versión | Commit | Resultado | Bandit | pip-audit | pytest | ZAP (A/M/B) | Reportes |
|---|---|---|---|---|---|---|---|---|---|
| #1 | | vulnerable | | UNSTABLE | | | | | |
| #2 | | corregida | | SUCCESS | | | | | |
| #3 | | corregida tras Dependabot | | SUCCESS | | | | | |

## 4. Registro de incidentes de monitorización (completar)

| Hora | Alerta / panel | Qué se observó | IP / ruta (de los logs) | Acción de respuesta | Estado |
|---|---|---|---|---|---|
| | PosibleFuerzaBruta | Ráfaga de logins fallidos y HTTP 429 | | Bloquear IP, revisar cuenta objetivo | |
| | EntradasMaliciosasBloqueadas | Intentos de SQLi / traversal / SSRF bloqueados por la app | | Revisar `EVENTO_SEGURIDAD`, evaluar WAF | |
| | SondeoDeRutasProtegidas | Muchos 401/403/404 | | Bloqueo por IP | |
