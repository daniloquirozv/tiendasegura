# Guía de ejecución y capturas – Evaluación Parcial 3

Sigue los bloques **en orden**: está pensado para minimizar esperas (ZAP es lo más lento) y para que cada captura quede con el número del cuadro **Pantallazo N** del documento EV3.

**Consejos para todas las capturas**
- Incluye en la imagen la **URL** o el **terminal completo** y, si puedes, la hora del sistema: prueba que lo hiciste tú.
- Windows: `Win+Shift+S` · Mac: `Cmd+Shift+4` · Linux: `PrintScreen`. Pega la imagen directo en el cuadro del Word.
- Cuando una captura es "varias cosas" (ej. 4 ataques), pega varias imágenes dentro del mismo cuadro.
- Comandos: se muestran para **Mac/Linux (bash)**; en **Windows PowerShell** solo cambia lo indicado como `# PowerShell:`.

## Identidad que aparece en las capturas (usuario y correo)

Para que en las imágenes figure `dan.quirozv` y `dan.quirozv@duocuc.cl` y no el nombre de tu perfil de Windows:

- **Copia el proyecto a una carpeta corta fuera de tu perfil**, por ejemplo `C:\EP3\tiendasegura`, y abre ahí la terminal. Así el *prompt* no muestra `C:\Users\<tu-usuario>\...`.
- **Git:** `git config --global user.name "dan.quirozv"` y `git config --global user.email "dan.quirozv@duocuc.cl"` (así los commits y PR muestran esa identidad).
- **Jenkins:** al crear el usuario administrador usa usuario `dan.quirozv` y correo `dan.quirozv@duocuc.cl`.
- **GitHub:** si tu cuenta usa otro nombre, es el nombre de tu cuenta real; no lo alteres, pero puedes cambiar el nombre público en Settings → Public profile.
- Si alguna captura muestra otro nombre o correo personal que no corresponda, recórtala antes de pegarla.

## Atajo para los Pantallazos 8, 9 y 13 (ataques con un solo comando)

`scripts/demo_ataques.py` ejecuta los 14 ataques contra tu instancia local, imprime cada respuesta con un veredicto (**VULNERABLE** o **BLOQUEADO**) y al final muestra las líneas del log con contraseñas o eventos de seguridad. Cabecera con tu usuario y correo incluida.

```powershell
# Windows (PowerShell), con la app ya levantada en http://localhost:5000
py scripts\demo_ataques.py
```
- Con la versión **vulnerable** esperas `14 vulnerables / 0 bloqueadas` → capturas el terminal para el **Pantallazo 8** y la sección de logs para el **9**.
- Con la versión **corregida** esperas `0 vulnerables / 14 bloqueadas` → **Pantallazo 13**.
- Sigue siendo recomendable agregar 2 o 3 capturas en el navegador (login con `admin' --`, alerta de XSS) porque se ven más claras para el evaluador.

---

## Mapa rápido: qué captura se toma en cada bloque

| Bloque | Qué haces | Capturas EV3 |
|---|---|---|
| 0 | Preparar el equipo | – |
| 1 | Subir la línea base a GitHub | – |
| 2 | Atacar la app vulnerable | 8, 9 |
| 3 | Levantar Jenkins y crear el pipeline | 1, 2 |
| 4 | Build #1 – versión vulnerable | 3, 5, 6, 7, 15, 16, 17, 18, 19 |
| 5 | Comparar código y correr pruebas (mientras ZAP trabaja) | 10, 11, 12 |
| 6 | Dependabot en GitHub | 30, 31, 32, 34, 36 |
| 7 | Build #2 – versión corregida | 4, 13, 20, 33, 35, 37, 38, 40 |
| 8 | Prometheus y Grafana | 21, 22, 23, 24 |
| 9 | Simular incidentes | 25, 26, 27, 28, 29 |
| 10 | Documentación | 14, 39 |

Tiempo total estimado: 3 h 30 min (ZAP en modo `full` puede tardar 10 a 30 minutos por ejecución; usa `baseline` si vas justo).

---

## Bloque 0 – Preparación (10 min)

1. Abre **Docker Desktop** y espera a que diga "Running". Comprueba:
   ```bash
   docker version
   docker compose version
   git --version
   ```
2. Descomprime `tiendasegura_EP3.zip` y abre una terminal **dentro** de la carpeta `tiendasegura`.
3. Crea tu archivo de configuración y cambia las contraseñas:
   ```bash
   cp .env.example .env            # PowerShell: copy .env.example .env
   ```
4. Cierra lo que use los puertos **5000, 3000, 9090 y 8080** (en Mac, el Receptor AirPlay usa el 5000).

---

## Bloque 1 – Subir la línea base a GitHub (10 min)

Dependabot solo propone actualizaciones si el repositorio parte con las **dependencias antiguas**, por eso el primer commit lleva el `requirements.txt` original.

1. En GitHub crea un repositorio **vacío** llamado `tiendasegura` (sin README). Si es privado, crea también un token (Settings → Developer settings → *Fine-grained tokens* → solo ese repositorio → permiso **Contents: Read-only**) para que Jenkins pueda clonarlo.
2. En la terminal (orden importante):
   ```bash
   git init -b main
   echo requirements.final.txt >> .git/info/exclude        # PowerShell: Add-Content .git/info/exclude requirements.final.txt
   cp requirements.txt requirements.final.txt               # respaldo de las versiones nuevas (PowerShell: copy)
   cp requirements.vulnerable.txt requirements.txt          # el repositorio parte con las versiones ORIGINALES
   git add .
   git status                                               # comprueba que .env NO aparece
   git commit -m "Línea base: app vulnerable y dependencias originales"
   git remote add origin https://github.com/<tu-usuario>/tiendasegura.git
   git push -u origin main
   ```
   (Si Git pide identificarte: `git config user.name "Tu Nombre"` y `git config user.email "tu@correo"`.)

---

## Bloque 2 – Atacar la app vulnerable (20 min) → Pantallazos 8 y 9

Solo en tu equipo. Levanta **solo la app** (rápido):

```bash
APP_VERSION=vulnerable docker compose up -d --build app
# PowerShell: $env:APP_VERSION="vulnerable"; docker compose up -d --build app
```
Abre `http://localhost:5000/health`; debe responder `{"status": "ok"}`.

**Pantallazo 8 – cuatro ataques** (una imagen por ataque, mostrando la barra de direcciones):

| # | Dónde | Qué escribir | Qué debe verse |
|---|---|---|---|
| a | `http://localhost:5000/login` | Usuario: `admin' --` · Contraseña: `x` | Te lleva a `/perfil/1` y muestra «Perfil de admin» con el RUT y la tarjeta completa (SQL Injection + datos sensibles) |
| b | `http://localhost:5000/buscar?q=<script>alert(1)</script>` | (en la URL) | Aparece una ventana emergente con «1» (XSS) |
| c | `http://localhost:5000/diagnostico?host=127.0.0.1; whoami` | (en la URL) | Dentro del resultado aparece `app` (el usuario del servidor): inyección de comandos |
| d | `http://localhost:5000/factura?archivo=../../../../etc/passwd` | (en la URL) | Se muestra el contenido de `/etc/passwd` (path traversal) |

Extras opcionales si quieres más evidencia: `/perfil/1` sin iniciar sesión (IDOR) y `/admin/usuarios?rol=admin`.

**Pantallazo 9 – contraseñas en el log.** Primero inicia sesión como `jperez` / `123456` y luego:
```bash
docker logs tiendasegura --tail 30
```
Deben verse líneas `Intento de login usuario=jperez password=123456`. Captura el terminal.

Cuando termines, baja los contenedores: `docker compose down`.

---

## Bloque 3 – Jenkins y el pipeline (30 min) → Pantallazos 1 y 2

1. Construye y levanta Jenkins con acceso a Docker:
   ```bash
   docker build -t jenkins-docker ./jenkins
   docker run -d --name jenkins --restart unless-stopped --user root -p 8080:8080 -p 50000:50000 -v jenkins_home:/var/jenkins_home -v /var/run/docker.sock:/var/run/docker.sock jenkins-docker
   ```
   (Windows con Docker Desktop: el mismo comando funciona en PowerShell.)
2. Comprueba que Jenkins ve Docker (si falla, no sigas):
   ```bash
   docker exec jenkins docker version
   docker exec jenkins docker compose version
   ```
3. Abre `http://localhost:8080`. Contraseña inicial:
   ```bash
   docker exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
   ```
   Elige **Install suggested plugins** y crea tu usuario administrador.
4. **Solo si el repositorio es privado:** Manage Jenkins → Credentials → (global) → Add Credentials → *Username with password* → usuario de GitHub y **token** como contraseña → ID `github-token`.
5. **New Item** → nombre `tiendasegura-pipeline` → **Pipeline** → OK. En *Pipeline*:
   - Definition: **Pipeline script from SCM** · SCM: **Git**
   - Repository URL: la de tu repositorio · Credentials: `github-token` (si aplica)
   - Branch Specifier: `*/main` · Script Path: `Jenkinsfile` → **Save**.

📸 **Pantallazo 1:** la página *Configure* del job con esos datos visibles (haz scroll y captura la sección Pipeline).
📸 **Pantallazo 2:** el archivo `Jenkinsfile` abierto en GitHub (o en VS Code), mostrando las etapas.

---

## Bloque 4 – Build #1: versión vulnerable (30-45 min, mayormente espera)

1. En el job pulsa **Build Now** (la primera vez usa los valores por defecto: `APP_VERSION=vulnerable`, `ZAP_MODO=full`). Desde la segunda vez aparece **Build with Parameters**.
2. Abre el build `#1` → **Console Output**. Mientras avanza, captura (usa `Ctrl+F` para encontrar cada texto):

| Pantallazo | Qué buscar en la consola | Qué debe verse |
|---|---|---|
| **5** Bandit | `Total issues (by severity)` | High 3 · Medium 4 · Low 4 |
| **6** pip-audit | `PYSEC` o `Fix Versions` | Lista de vulnerabilidades en flask, werkzeug, jinja2, requests, urllib3, idna y certifi |
| **7** pytest | `failed` | `22 failed, 1 passed` |
| **16** ZAP | `FAIL-NEW` / `WARN-NEW` / `Total of` | El escaneo avanzando y el resumen final de alertas |

3. **Pantallazo 15:** el bloque `stage('DAST - OWASP ZAP')` del Jenkinsfile (en GitHub o VS Code).
4. Cuando termine, el build debe quedar **amarillo (UNSTABLE)**: es lo esperado (los controles detectaron vulnerabilidades).
   📸 **Pantallazo 3:** página del job con la **Stage View** (todas las etapas) del build #1.
   📸 **Pantallazo 17:** página del build → **Build Artifacts** (lista de `bandit_vulnerable.txt`, `pip_audit_vulnerable.txt`, `zap_report_vulnerable.html`, `trazabilidad_…`).
5. Descarga `zap_report_vulnerable.html` y ábrelo en el navegador:
   📸 **Pantallazo 18:** la parte superior con el resumen de alertas por riesgo (Alto/Medio/Bajo).
   📸 **Pantallazo 19:** 2 o 3 alertas abiertas con detalle (URL, parámetro, evidencia): por ejemplo *SQL Injection*, *Cross Site Scripting* y *Path Traversal*, si aparecen.
6. Anota los **números de alertas por nivel**: los necesitas para los campos amarillos de la tarea 6.

> **Si algo falla**
> - Rojo en *Construcción* o *Despliegue*: lee las últimas líneas de la consola; casi siempre es Docker sin acceso (repite el paso 2 del Bloque 3).
> - ZAP no descarga la imagen: revisa tu conexión a Internet (`docker pull ghcr.io/zaproxy/zaproxy:stable`).
> - ¿Vas justo de tiempo? Ejecuta **Build with Parameters** con `ZAP_MODO=baseline` (2-3 minutos).

---

## Bloque 5 – Código y pruebas (hazlo mientras corre ZAP; 25 min) → Pantallazos 10, 11 y 12

### Pantallazo 12 – pruebas antes y después (no necesitas Python, solo Docker)
```bash
docker build --target tools --build-arg APP_VERSION=vulnerable -t tools:vuln .
docker build --target tools --build-arg APP_VERSION=corregida  -t tools:corr .
docker run --rm tools:vuln python -m pytest tests -q
docker run --rm tools:corr python -m pytest tests -q
```
Captura el terminal con ambos resultados: **`22 failed, 1 passed`** y **`23 passed`**.

### Pantallazos 10 y 11 – comparación antes/después
Abre la carpeta en VS Code (`code .`), abre `app_vulnerable.py` y `app.py` **lado a lado** (arrastra una pestaña a la derecha) y usa `Ctrl+F` en cada uno:

| Captura | Vulnerabilidad | En `app_vulnerable.py` (aprox. línea) | En `app.py` busca |
|---|---|---|---|
| **10** | SQL Injection (login) | 155 (`query = "SELECT * ... '" + usuario`) | `FIX-13` |
| **10** | XSS | 118 (`\| safe`) y 201 | `FIX-07` |
| **11** | Inyección de comandos | 229 (`shell=True`) | `FIX-20` |
| **11** | Path traversal | 238 (`os.path.join`) | `FIX-21` |
| **11** | Deserialización (`pickle`) | 247 (`pickle.loads`) | `FIX-22` |
| **11** | SSRF | 261 (`requests.get(url`) | `FIX-23` |

Alternativa sin VS Code: `git diff --no-index app_vulnerable.py app.py` y captura los tramos correspondientes.

---

## Bloque 6 – Dependabot en GitHub (30 min) → Pantallazos 30, 31, 32, 34 y 36

1. En tu repositorio: **Settings → Advanced Security** (en algunas cuentas se llama *Code security*). Activa **Dependency graph**, **Dependabot alerts** y **Dependabot security updates**. *Dependabot version updates* queda activo porque existe `.github/dependabot.yml`.
   📸 **Pantallazo 30:** esa página con los tres interruptores en *Enabled*.
2. 📸 **Pantallazo 31:** el archivo `.github/dependabot.yml` abierto en el repositorio.
3. **Insights → Dependency graph → Dependabot** → pulsa **Check for updates** en el ecosistema *pip* (y revisa la pestaña **Security → Dependabot alerts**).
   📸 **Pantallazo 32:** la lista de alertas de Dependabot (Flask, Werkzeug, urllib3…) o el panel Dependabot con el trabajo de actualización.
4. Espera de 1 a 5 minutos y abre **Pull requests**. Debe aparecer un PR agrupado del tipo «deps: bump the python-deps group…» (pueden aparecer además PR individuales de seguridad; los repetidos se cierran solos o puedes cerrarlos tú).
5. Abre el PR agrupado: pestaña **Files changed** (verás `requirements.txt` con las versiones nuevas) y pestaña **Checks** (el workflow **Verificar dependencias** debe quedar en verde).
   📸 **Pantallazo 34:** la página del PR con los checks en verde (y, si puedes, el diff de `requirements.txt`).
6. Pulsa **Merge pull request**.
   📸 **Pantallazo 36:** pestaña **Commits** de la rama `main` (línea base → merge del PR) y la lista de PR cerrados.

> Si el workflow falla o Dependabot no propone nada, copia tu respaldo `requirements.final.txt` sobre `requirements.txt`, haz commit y push; esas versiones ya fueron verificadas (pip-audit sin hallazgos y 23 pruebas en verde). Describe en el informe que aplicaste las versiones manualmente y por qué.

---

## Bloque 7 – Build #2: versión corregida (25-40 min) → Pantallazos 4, 13, 20, 33, 35, 37, 38 y 40

1. Jenkins → job → **Build with Parameters** → `APP_VERSION = corregida`, `ZAP_MODO = full` (o `baseline`) → **Build**. (Jenkins descarga el último commit, por lo que ya incluye el PR fusionado.)
2. Resultado esperado: etapas en verde; Bandit 0 hallazgos, pip-audit «No known vulnerabilities found», pytest `23 passed`. ZAP puede dejar el build en amarillo por advertencias menores: es aceptable y debes explicarlas en el informe.
   📸 **Pantallazo 4:** Stage View del build corregido.
   📸 **Pantallazo 35:** consola del build con el stage de pip-audit sin hallazgos (o la Stage View tras la fusión del PR).
   📸 **Pantallazo 33:** pip-audit **antes** (consola del build #1: lista de vulnerabilidades) y **después** (consola del build #2: «No known vulnerabilities found»), en la misma imagen o en dos.
   📸 **Pantallazo 40:** la Stage View completa con todas las etapas de seguridad.
3. Descarga `zap_report_corregida.html` y ábrelo. 📸 **Pantallazo 20:** su resumen de alertas.
4. 📸 **Pantallazo 37:** *Build Artifacts* del build #2.
   📸 **Pantallazo 38:** *Build History* del job (lista de builds con colores) y el archivo `trazabilidad_corregida_build<N>.txt` abierto desde los artefactos.
5. **Pantallazo 13 – los mismos ataques ahora bloqueados** (la app corregida queda desplegada en `http://localhost:5000`):

| Ataque | Resultado esperado |
|---|---|
| Login con `admin' --` | «Usuario o contraseña incorrecta» (HTTP 401) |
| `/buscar?q=<script>alert(1)</script>` | El texto aparece como texto, sin ventana emergente |
| `/perfil/1` sin iniciar sesión | Te devuelve a `/login` |
| Inicia sesión como `jperez`/`123456` y abre `/perfil/1` | «Error 403: Forbidden» |
| `/factura?archivo=../../../../etc/passwd` (con sesión) | «Error 400: Bad Request» |
| `/diagnostico?host=127.0.0.1; whoami` | 403 (solo admin) |

> En el despliegue hecho por Jenkins no existe tu archivo `.env` (no se sube a GitHub), así que: **Grafana usa la contraseña por defecto `Cambia-Esta-Clave-Grafana-2026`** y la contraseña del usuario `admin` de la app es aleatoria (usa `jperez`/`123456` para tus pruebas).

---

## Bloque 8 – Prometheus y Grafana (15 min) → Pantallazos 21, 22, 23 y 24

La app corregida debe estar desplegada (Bloque 7).

| Captura | Dónde | Qué debe verse |
|---|---|---|
| **21** | `http://localhost:9090/targets` | El job `tiendasegura` en **UP** (verde) |
| **24** | `http://localhost:9090/alerts` | Las 5 reglas: PosibleFuerzaBruta, ErroresServidorAnormales, SondeoDeRutasProtegidas, EntradasMaliciosasBloqueadas, AplicacionCaida (en verde = sin disparar) |
| **22** | `http://localhost:3000` (usuario `admin`) → **Connections → Data sources → Prometheus** → baja y pulsa **Test** | «Successfully queried the Prometheus API» |
| **23** | **Dashboards →** «TiendaSegura – Monitorización de seguridad» | El dashboard completo con la aplicación funcionando |

Antes de capturar el 23, genera un poco de tráfico normal: entra a `http://localhost:5000`, inicia sesión con `jperez`/`123456`, navega 4 o 5 páginas.

---

## Bloque 9 – Simular incidentes y documentarlos (25 min) → Pantallazos 25 a 29

1. 📸 **Pantallazo 25:** el dashboard ahora, **antes** de la simulación (estado normal). Pon el rango en *Last 15 minutes*.
2. Lanza la simulación contra tu instancia local (solo acepta localhost):
   ```bash
   python scripts/simular_incidentes.py --rondas 3
   ```
   Si no tienes Python instalado, usa Docker:
   ```bash
   docker run --rm --network tienda-net -v "$(pwd)/scripts:/s" python:3.13-slim python /s/simular_incidentes.py --url http://tiendasegura:5000 --rondas 3
   # PowerShell: reemplaza "$(pwd)/scripts" por "${PWD}/scripts"
   ```
3. **Apenas termine** (las alertas se mantienen disparadas cerca de 1 minuto):
   📸 **Pantallazo 26:** dashboard con los picos: logins fallidos, eventos de seguridad por tipo, respuestas 401/403/404.
   📸 **Pantallazo 27:** `http://localhost:9090/alerts` con alertas en rojo **FIRING** (deberían ser PosibleFuerzaBruta, SondeoDeRutasProtegidas y EntradasMaliciosasBloqueadas). Si se apagaron, vuelve a ejecutar el script.
4. 📸 **Pantallazo 28:** los logs de seguridad:
   ```bash
   docker logs tiendasegura 2>&1 | grep EVENTO_SEGURIDAD | tail -30
   # PowerShell: docker logs tiendasegura 2>&1 | Select-String EVENTO_SEGURIDAD | Select-Object -Last 30
   ```
   Cada línea trae `tipo`, `ip`, `ruta` y un `req` (ID de la petición): úsalos para completar la tabla de incidentes.
5. **Opcional (bonus):** simula una caída: `docker stop tiendasegura`, espera 45 segundos, captura la alerta **AplicacionCaida** en `/alerts` y reinicia con `docker start tiendasegura`.
6. Completa en el EV3 las tablas de las tareas 8 y 9 con las horas, IP y valores que viste. 📸 **Pantallazo 29:** la tabla de incidentes ya completada (captura de Word).

---

## Bloque 10 – Documentación (15 min) → Pantallazos 14 y 39

1. 📸 **Pantallazo 14:** `docs/INFORME_SEGURIDAD.md` abierto (en VS Code con vista previa, `Ctrl+Shift+V`) mostrando la tabla de vulnerabilidades, junto a la carpeta `evidencias/` con `antes` y `despues`.
2. 📸 **Pantallazo 39:** `docs/TRAZABILIDAD.md` (matriz y etapas del SDLC) y la sección de riesgos residuales del informe.
3. Completa los **campos amarillos** del EV3 con estos datos:

| Campo | De dónde sale |
|---|---|
| URL del repositorio | GitHub |
| N.º de build, fecha, commit, resultado | Jenkins → Build History / `trazabilidad_*.txt` |
| Alertas ZAP por nivel y por tipo | `zap_report_*.html` (resumen) |
| PR de Dependabot (n.º, fecha, hash) | GitHub → Pull requests |
| Horas, IP y valores de incidentes | Grafana y `docker logs` (Bloque 9) |

## Entregables finales (revisa antes de subir)

- [ ] `Desarrollo_EV3_completado.docx` con los 40 pantallazos y sin campos amarillos
- [ ] `app.py` corregido
- [ ] `Jenkinsfile`
- [ ] `zap_report_vulnerable.html` (y, si puedes, `zap_report_corregida.html`)

## Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `checkout scm` falla en Jenkins | El job debe ser *Pipeline script from SCM*; revisa URL y credencial |
| `docker: not found` dentro de Jenkins | Reconstruye con `jenkins/Dockerfile` y monta el socket (Bloque 3) |
| Puerto 5000/3000/9090 ocupado | Cierra el programa que lo usa; `docker compose down` y reintenta |
| Build amarillo en la versión vulnerable | Es lo esperado. Rojo = error real: lee la consola |
| Grafana pide contraseña | Si desplegó Jenkins: `Cambia-Esta-Clave-Grafana-2026`; si desplegaste tú con `.env`, la de ese archivo |
| Grafana sin datos | Mira `http://localhost:9090/targets`; el job `tiendasegura` debe estar UP |
| No aparecen alertas FIRING | Ejecuta de nuevo el simulador y captura dentro del siguiente minuto |
| Dependabot no abre PR | Espera unos minutos, pulsa *Check for updates* y, si sigue sin aparecer, usa el plan B del Bloque 6 |
