# Plan de desarrollo paso a paso – Evaluación Parcial 3 (4 horas)

Cada fase indica **qué aprendes**, **qué hacer** y **qué pantallazo pegar en el formato EV3**. El código, el pipeline y la configuración ya están en esta carpeta; tu trabajo es ejecutarlos, entender cada parte y capturar la evidencia.

| Fase | Tiempo | Objetivo | Tareas EV3 |
|---|---|---|---|
| 0 | 20 min | Preparar el entorno y subir la línea base a GitHub | – |
| 1 | 25 min | Explotar la app vulnerable (línea base) | 2 |
| 2 | 30 min | Pipeline en Jenkins con la versión vulnerable | 1, 2, 5, 6 |
| 3 | 40 min | Entender y aplicar las correcciones de código | 3, 4 |
| 4 | 35 min | Gestión de dependencias con Dependabot | 10, 11, 12 |
| 5 | 20 min | Pipeline con la versión corregida (quality gate en verde) | 1, 2, 6 |
| 6 | 30 min | Monitorización con Grafana y simulación de incidentes | 7, 8, 9 |
| 7 | 25 min | Documentación y trazabilidad | 13, 14 |

> **Para ejecutar y capturar:** sigue `docs/CAPTURAS_PASO_A_PASO.md` (numerado según los cuadros «Pantallazo N» del EV3).
> **Regla de oro:** toma el pantallazo *en el momento*. La base de la versión vulnerable se reinicia en cada arranque.
> **Solo local:** la app es vulnerable a propósito. No la expongas a Internet ni escanees sitios ajenos.

---

## Fase 0 – Preparación (20 min)

**Aprendes:** qué piezas componen un entorno DevSecOps.

1. Instala **Docker Desktop** y **Git**; crea una cuenta en **GitHub**. Comprueba: `docker --version` y `docker compose version`.
2. Copia `.env.example` a `.env` y cambia las contraseñas.
3. Sube la **línea base** a GitHub (el orden importa: Dependabot solo propone actualizaciones si el repositorio tiene versiones antiguas, por eso `requirements.txt` empieza con el contenido original):
   ```bash
   cp requirements.txt requirements.final.txt && cp requirements.vulnerable.txt requirements.txt   # Windows: copy
   git init -b main && git add . && git reset requirements.final.txt
   git commit -m "Línea base: app vulnerable y dependencias originales"
   git remote add origin https://github.com/<tu-usuario>/tiendasegura.git && git push -u origin main
   ```
   (Crea antes un repositorio **vacío** en GitHub. Con `git status` verifica que `.env` NO se sube. `requirements.final.txt` es solo tu respaldo local de las versiones verificadas; agrégalo a `.git/info/exclude`.)
4. Levanta Jenkins con acceso a Docker (usa el `Dockerfile` de `jenkins/`):
   ```bash
   docker build -t jenkins-docker ./jenkins
   docker run -d --name jenkins --restart unless-stopped --user root -p 8080:8080 -p 50000:50000 \
     -v jenkins_home:/var/jenkins_home -v /var/run/docker.sock:/var/run/docker.sock jenkins-docker
   docker logs jenkins        # busca la contraseña inicial de administrador
   ```
   Abre `http://localhost:8080`, elige **Install suggested plugins** y crea tu usuario.
   *Alternativa:* instalar Jenkins directamente en el equipo (en Windows el `Jenkinsfile` ya usa `bat` automáticamente).

📸 *Pantallazo:* Jenkins iniciado (panel principal) y `docker version` funcionando dentro de Jenkins: `docker exec jenkins docker version`.

---

## Fase 1 – Línea base: explotar la app vulnerable (25 min)

**Aprendes:** cómo se ve cada falla del OWASP Top 10 desde el lado del atacante.

1. Levanta solo la versión vulnerable:
   ```bash
   APP_VERSION=vulnerable docker compose up -d --build        # Windows PowerShell: $env:APP_VERSION="vulnerable"; docker compose up -d --build
   ```
   Verifica `http://localhost:5000/health`.
2. Reproduce las fallas con el navegador (los comandos `curl` equivalentes están en `evidencias/antes/`):

   | Prueba | Qué hacer | Qué ves |
   |---|---|---|
   | SQL Injection (login) | Usuario `admin' --`, cualquier contraseña | Entras como admin sin contraseña |
   | SQL Injection (UNION) | `/buscar?q=zzz' UNION SELECT usuario,password FROM usuarios --` | Usuarios y hashes en la lista |
   | XSS reflejado | `/buscar?q=<script>alert(1)</script>` | Se ejecuta el script |
   | XSS almacenado | Comentario `<img src=x onerror=alert(1)>` | Se ejecuta para todos los visitantes |
   | IDOR | `/perfil/1` sin iniciar sesión | RUT y tarjeta completa del admin |
   | Inyección de comandos | `/diagnostico?host=127.0.0.1; whoami` | Se ejecuta `whoami` en el servidor |
   | Path traversal | `/factura?archivo=../../../../etc/passwd` | Se lee un archivo del sistema |
   | Deserialización | `/preferencias` con un objeto pickle | El servidor ejecuta código |
   | SSRF | `/vista-previa?url=http://127.0.0.1:5000/api/pagos/config` | Se filtra la API key |
   | Control de acceso | `/admin/usuarios?rol=admin` | Lista de usuarios y hashes |
3. Mira `docker logs tiendasegura`: verás **contraseñas en texto claro** en el log.

📸 *Pantallazos (EV3 tarea 2):* al menos 4 pruebas (SQLi, XSS, inyección de comandos, path traversal) + el log con contraseñas.

Cuando termines: `docker compose down`.

---

## Fase 2 – Pipeline en Jenkins con la versión vulnerable (30 min)

**Aprendes:** qué hace cada etapa del pipeline y cómo un *quality gate* convierte hallazgos en un build `UNSTABLE`.

1. Usa el repositorio de GitHub que subiste en la Fase 0.
2. En Jenkins: **Nueva tarea → Pipeline** → *Pipeline script from SCM* → Git → URL de tu repositorio → rama `*/main` → *Script Path* `Jenkinsfile`.
   (Si tu repositorio es privado, agrega una credencial de GitHub con un token personal.)
3. **Construir con parámetros** → `APP_VERSION = vulnerable`, `ZAP_MODO = full` (tarda ~10-20 min; usa `baseline` si vas justo de tiempo).
4. Observa las etapas (vista *Stage View*) y entiende cada una:

   | Etapa | Qué hace | Aprendizaje |
   |---|---|---|
   | Checkout | Descarga el código | Trazabilidad: queda el commit del build |
   | Construcción | `docker build` de la app y de la imagen de herramientas | Imágenes reproducibles |
   | SAST – Bandit | Analiza el código fuente | Detecta SQLi, `shell=True`, `pickle`, MD5, debug |
   | Dependencias – pip-audit | Busca CVE en `requirements` | 30 vulnerabilidades en 7 paquetes |
   | Pruebas de seguridad | 23 pruebas pytest | Una prueba por vulnerabilidad: fallan 22 |
   | Despliegue | `docker compose up` (app + Prometheus + Grafana) | Entorno de producción simulado |
   | DAST – ZAP | Escanea la app en ejecución | Encuentra lo que solo se ve en ejecución |

5. El build debe quedar **amarillo (UNSTABLE)**: es lo esperado, porque los controles detectaron problemas.
6. En el build → **Build Artifacts** descarga `zap_report_vulnerable.html`, `bandit_vulnerable.txt`, `pip_audit_vulnerable.txt`.

📸 *Pantallazos:* Jenkinsfile en pantalla, *Stage View*, consola de Bandit, consola de pip-audit, resultados de pytest, **reporte ZAP abierto en el navegador** (resumen de alertas y 2-3 alertas con detalle).
📎 *Adjuntar:* `Jenkinsfile` y `zap_report_vulnerable.html`.

---

## Fase 3 – Entender y aplicar las correcciones (40 min)

**Aprendes:** programación segura: consultas parametrizadas, escape de salida, validación, autorización, hashing, secretos.

1. Compara las dos versiones lado a lado:
   ```bash
   git diff --no-index app_vulnerable.py app.py        # o abre ambos en VS Code: "Compare Selected"
   ```
2. Recorre `docs/INFORME_SEGURIDAD.md` §3 y busca en `app.py` cada comentario `FIX-nn`. Para cada vulnerabilidad responde con tus palabras: **¿qué podía hacer el atacante? ¿qué cambió? ¿qué prueba lo demuestra?**
3. Ejecuta las pruebas en tu equipo:
   ```bash
   python -m venv venv && source venv/bin/activate        # Windows: .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt pytest
   python -m pytest tests -q                                # corregida: 23 pasan
   APP_MODULE=app_vulnerable python -m pytest tests -q      # vulnerable: 22 fallan  (PowerShell: $env:APP_MODULE="app_vulnerable")
   ```
4. Repite 2-3 ataques de la Fase 1 contra la versión corregida (`APP_VERSION=corregida docker compose up -d --build`) y observa que ahora responden 400/403 o se escapan. Los resultados esperados están en `evidencias/despues/`.
5. Completa la tabla del informe (sección 6) con los hallazgos de tu reporte ZAP.

📸 *Pantallazos (EV3 tareas 3 y 4):* diff antes/después de al menos 5 cambios (SQLi, XSS, comandos, traversal, pickle), pytest en rojo y en verde, ataques bloqueados.
📎 *Adjuntar:* `app.py` corregido.

> 🎓 **Para aprender de verdad:** en esta fase renombra `app.py` a `app_referencia.py` y reescribe tú al menos 5 correcciones (SQLi, XSS, comandos, traversal, pickle) mirando el informe. Las pruebas de `tests/` te dicen si lo lograste. Entrega tu versión, usando la de referencia para lo que te falte.

> 💡 Tip de estudio: en la defensa, explica **por qué** una consulta parametrizada evita SQLi (el dato nunca se interpreta como código SQL) y **por qué** escapar al *mostrar* previene XSS aunque el dato malicioso esté en la base.

---

## Fase 4 – Gestión de dependencias con Dependabot (35 min)

**Aprendes:** gestión de riesgo de terceros (A06) y automatización del parcheo. Antes de este paso, un build `corregida` fallaría en pip-audit (dependencias antiguas): es el *quality gate* funcionando.

1. Confirma que en GitHub `requirements.txt` tiene las versiones **originales** (Fase 0). Si ya habías subido la versión actualizada, vuelve a poner la original y haz commit.
2. En GitHub → *Settings → Advanced Security*: activa **Dependency graph**, **Dependabot alerts**, **Dependabot security updates** y **Dependabot version updates**. El archivo `.github/dependabot.yml` ya está en el repositorio.
3. Fuerza una revisión: *Insights → Dependency graph → Dependabot → Last checked → Check for updates*.
4. Dependabot abrirá un Pull Request (y alertas) con las actualizaciones. Abre el PR y comprueba que el workflow **Verificar dependencias** corre `pip-audit`, Bandit y las pruebas.
5. Revisa el PR, **fusiónalo** y ejecuta en Jenkins **Build with Parameters** con `APP_VERSION=corregida`. Verifica que pip-audit y pytest siguen en verde: así demuestras que las actualizaciones no introdujeron nuevas vulnerabilidades.
   Si el PR de Dependabot no cubre todo (por ejemplo `gunicorn`, que no estaba en el original), usa como referencia `requirements.final.txt` (versiones ya verificadas con pip-audit, `pip check` y pytest).
6. Completa la tabla de la sección 5 del informe con las versiones que realmente propuso Dependabot.

📸 *Pantallazos (EV3 tareas 10-12):* configuración de Dependabot activada, `dependabot.yml`, alertas, el PR con sus *checks*, `pip-audit` antes (30) y después (0), build de Jenkins posterior a la fusión.

---

## Fase 5 – Pipeline con la versión corregida (20 min)

1. Tras fusionar el PR de Dependabot (Fase 4): **Construir con parámetros** → `APP_VERSION = corregida`.
2. Resultado esperado: etapas en verde; Bandit 0 hallazgos, pip-audit 0, pytest 23/23. ZAP puede dejar el build en `UNSTABLE` por advertencias menores (por ejemplo cabeceras informativas): documenta cada una en el informe, y si la alerta es de nivel alto, corrígela y repite.
3. Descarga `zap_report_corregida.html` y compáralo con el de la versión vulnerable.

📸 *Pantallazos:* *Stage View* verde, consola de ZAP, reporte `corregida` junto al `vulnerable`.

---

## Fase 6 – Monitorización con Grafana (30 min)

**Aprendes:** observabilidad de seguridad: métricas → alertas → respuesta.

1. Con la versión corregida desplegada (el pipeline ya levantó todo; o `docker compose up -d --build`):
   - Prometheus: `http://localhost:9090/targets` (debe decir **UP**) y `/alerts`.
   - Grafana: `http://localhost:3000` (usuario `admin`, contraseña de tu `.env`). El dashboard **TiendaSegura – Monitorización de seguridad** y la fuente de datos ya vienen provisionados.
2. Genera incidentes contra tu instancia local (el script solo acepta localhost):
   ```bash
   python scripts/simular_incidentes.py --rondas 3
   ```
3. En 1-2 minutos observa: logins fallidos (fuerza bruta), eventos por tipo (`login_bloqueado`, `entrada_bloqueada`, `acceso_sin_login`), respuestas 401/403/404 y alertas disparadas en Prometheus.
4. Busca la huella en los logs, con ID de petición y IP:
   ```bash
   docker logs tiendasegura | grep EVENTO_SEGURIDAD
   ```
5. Registra cada incidente en `docs/TRAZABILIDAD.md` §4: qué alerta saltó, qué mostraba, qué harías (bloquear IP, rotar credenciales, revisar logs).

📸 *Pantallazos (EV3 tareas 7-9):* Prometheus *targets* UP, dashboard antes y durante la simulación, alertas en `/alerts`, líneas `EVENTO_SEGURIDAD`, tu tabla de incidentes.

> Con la versión vulnerable (`APP_VERSION=vulnerable`) el dashboard también muestra logins fallidos y errores 5xx, pero no los eventos de seguridad: la app no los emite. Esa diferencia es un buen argumento para tu informe.

---

## Fase 7 – Documentación y trazabilidad (25 min)

1. Completa `docs/TRAZABILIDAD.md` (§3 ejecuciones del pipeline, §4 incidentes) y la sección 6 del informe.
2. Pega en el formato EV3 los pantallazos por tarea (tabla en `docs/TRAZABILIDAD.md` §1 indica la sección de cada uno).
3. Verifica el checklist final:

- [ ] `app.py` corregido (con comentarios `FIX-nn`)
- [ ] `Jenkinsfile`
- [ ] Reporte ZAP en HTML (idealmente de la versión vulnerable *y* de la corregida)
- [ ] EV3 con pantallazos en cada tarea
- [ ] Informe de vulnerabilidades completo (antes/después, ZAP, dependencias)
- [ ] Registro de incidentes de monitorización
- [ ] Historial de Git con al menos: línea base → PR de Dependabot fusionado (y su build posterior)

---

## Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `docker: command not found` dentro de Jenkins | Construye la imagen de `jenkins/` y monta el socket (Fase 0 paso 4) |
| `checkout scm` falla | Crea la tarea como *Pipeline script from SCM*, no como *Pipeline script* |
| ZAP no llega a la app | El pipeline ya usa la red `tienda-net` y el nombre `tiendasegura`; no uses `localhost` desde ZAP |
| El puerto 5000, 3000 o 9090 está ocupado | Cierra el programa que lo usa (en Mac, el Receptor AirPlay usa 5000) |
| El build vulnerable sale amarillo | Es lo esperado (hallazgos). Rojo = error real del pipeline: lee la consola |
| `Set-ExecutionPolicy` en PowerShell | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Grafana sin datos | Revisa `http://localhost:9090/targets`; el job `tiendasegura` debe estar UP |
