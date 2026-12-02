# Informe de revisión de seguridad – TiendaSegura

**Asignatura:** OCY1102 Ciberseguridad en Desarrollo – Evaluación Parcial 3
**Aplicación:** TiendaSegura (Flask, SQLite) – archivos `app_vulnerable.py` (antes) y `app.py` (después)
**Alcance:** código, dependencias, configuración de contenedor y monitorización. Solo entornos locales.

> Los resultados de OWASP ZAP (sección 6) y las capturas de Jenkins/Grafana/GitHub se completan con la ejecución en tu equipo. Todo lo demás en este informe fue ejecutado y verificado; los archivos de evidencia están en `evidencias/`.

---

## 1. Resumen ejecutivo

| Control | Antes (vulnerable) | Después (corregida) | Evidencia |
|---|---|---|---|
| Pruebas de seguridad automatizadas (pytest, 23 pruebas) | **22 fallan**, 1 pasa | **23 pasan** | `evidencias/antes/pytest_vulnerable.txt` |
| SAST – Bandit | **11 hallazgos** (3 altos, 4 medios, 4 bajos) | **0 hallazgos** | `evidencias/antes/bandit_vulnerable.txt`, `evidencias/despues/bandit_corregida.txt` |
| SCA – pip-audit (dependencias) | **30 vulnerabilidades** en 7 paquetes | **0** | `evidencias/antes/pip_audit_vulnerable.txt`, `evidencias/despues/pip_audit_corregida.txt` |
| Explotación manual (14 pruebas) | 14 de 14 fallas explotables | Todas bloqueadas | `evidencias/antes/` y `evidencias/despues/` |
| DAST – OWASP ZAP | *Pendiente: lo genera tu pipeline* | *Pendiente* | `reportes/zap_report_*.html` |

## 2. Metodología (revisión continua en todo el SDLC)

| Etapa del SDLC | Revisión / control aplicado | Herramienta |
|---|---|---|
| Diseño / requisitos | Modelo de amenazas con OWASP Top 10 2021; definición de controles (autenticación, autorización, validación, registro) | Este informe |
| Codificación | Revisión manual de código + análisis estático (SAST) | Bandit |
| Dependencias | Análisis de composición de software (SCA) y actualizaciones automáticas | pip-audit, Dependabot |
| Pruebas | Pruebas de seguridad automatizadas, una por vulnerabilidad | pytest |
| Construcción | Imagen Docker con usuario sin privilegios, sin secretos, `cap_drop: ALL` | Docker |
| Despliegue / pruebas dinámicas | Escaneo DAST de la aplicación en ejecución | OWASP ZAP |
| Operación | Métricas, alertas y logs de eventos de seguridad | Prometheus, Grafana |

El pipeline `Jenkinsfile` ejecuta estos controles y falla el build de la versión **corregida** si alguno detecta problemas (*quality gate*). Con la versión **vulnerable** los mismos controles marcan el build como `UNSTABLE`, lo que sirve de evidencia "antes".

## 3. Registro de vulnerabilidades de código (antes → después)

Cada corrección está marcada en `app.py` con un comentario `FIX-nn`. "Línea" se refiere a `app_vulnerable.py`.

| # | Vulnerabilidad | OWASP 2021 / CWE | Línea | Corrección (`FIX`) | Prueba que la valida |
|---|---|---|---|---|---|
| V01 | Secretos en el código (`SECRET_KEY`, clave de admin, API key de pagos) | A02, A05 / CWE-798 | 27, 34-36 | Se leen de variables de entorno; si faltan se generan al azar (FIX-01) | `test_api_key_no_expuesta` |
| V02 | Cookie de sesión sin `HttpOnly`; cookie extra `recordar_usuario` con el usuario en claro | A05, A07 / CWE-1004 | 28, 167 | `HttpOnly`, `SameSite=Lax`, `Secure` opcional; cookie eliminada (FIX-02, FIX-15) | `test_cookie_de_sesion_httponly_y_sin_cookie_extra` |
| V03 | Modo `DEBUG` activo y escucha en `0.0.0.0` (consola de Werkzeug accesible) | A05 / CWE-489 | 29, 281 | `debug=False`; host `127.0.0.1` por defecto (FIX-03) | `test_debug_desactivado` |
| V04 | Contraseñas escritas en el log (nivel DEBUG) | A09 / CWE-532 | 38-41, 153 | Nivel INFO y registro sin contraseña (FIX-04) | `test_contrasena_no_se_registra_en_logs` |
| V05 | Datos del usuario sin sanear en logs (inyección de logs) | A09 / CWE-117 | 153 | `limpiar_log()` elimina saltos de línea y caracteres de control (FIX-05) | revisión de código |
| V06 | Contraseñas con MD5 sin sal | A02 / CWE-327, CWE-916 | 68-69, 88-90 | `generate_password_hash` / `check_password_hash` (scrypt, con sal) (FIX-06) | `test_contrasenas_no_estan_en_md5` |
| V07 | **SQL Injection en el login** (`admin' --` entra como admin) | A03 / CWE-89 | 155-159 | Consulta parametrizada (FIX-13) | `test_sqli_login_no_permite_bypass` |
| V08 | **SQL Injection en `/buscar`** (UNION extrae usuarios y hashes) | A03 / CWE-89 | 196-198 | Consulta parametrizada (FIX-13) | `test_sqli_buscar_no_extrae_datos` |
| V09 | **XSS reflejado** (`/buscar`, mensaje de login) y `\| safe` en la plantilla | A03 / CWE-79 | 118, 171, 201-202 | Salida escapada con `Markup.format`; se elimina `\| safe`; mensaje de error genérico (FIX-07, FIX-16) | `test_xss_reflejado_escapado` |
| V10 | **XSS almacenado** en comentarios | A03 / CWE-79 | 215 | Escape al mostrar + límites de longitud (FIX-07) | `test_xss_almacenado_escapado` |
| V11 | Sin protección **CSRF** en formularios POST | A01 / CWE-352 | todos los POST | Token CSRF por sesión validado en `before_request` (FIX-08) | `test_csrf_es_obligatorio` |
| V12 | Sin límite de intentos de login (fuerza bruta) | A07 / CWE-307 | 141-171 | Máx. 5 fallos / 5 min por IP+usuario → HTTP 429 (FIX-12) | `test_fuerza_bruta_se_bloquea` |
| V13 | Fijación de sesión | A07 / CWE-384 | 161-165 | `session.clear()` antes de iniciar sesión; sesión de 30 min (FIX-14) | revisión de código |
| V14 | **IDOR** en `/perfil/<id>`: cualquiera ve datos de cualquiera, sin login | A01 / CWE-639 | 180-190 | Requiere sesión y ser dueño o admin (FIX-17) | `test_perfil_requiere_sesion`, `test_idor_no_permite_ver_perfil_ajeno` |
| V15 | Número de tarjeta completo guardado y mostrado | A02 / CWE-312 | 88-90, 188 | Solo se guardan los últimos 4 dígitos y se muestran enmascarados (FIX-18) | `test_tarjeta_siempre_enmascarada` |
| V16 | **Inyección de comandos** en `/diagnostico` (`shell=True`) | A03 / CWE-78 | 223-232 | Solo admin, validación con expresión regular, `subprocess.run([...], shell=False)` (FIX-19, FIX-20) | `test_inyeccion_de_comandos_bloqueada` |
| V17 | **Path traversal** en `/factura` (lee `/etc/passwd`) | A01 / CWE-22 | 235-240 | Lista blanca `factura_<n>.txt`, `realpath`, requiere sesión y propiedad (FIX-21) | `test_path_traversal_bloqueado`, `test_factura_de_otro_usuario_denegada` |
| V18 | **Deserialización insegura** (`pickle.loads` ejecuta código) | A08 / CWE-502 | 247 | JSON con validación de claves y valores (FIX-22) | `test_pickle_ya_no_se_deserializa` |
| V19 | **SSRF** en `/vista-previa` (llega a servicios internos y filtra la API key) | A10 / CWE-918 | 261 | Solo http/https a IP públicas, sin redirecciones, requiere sesión, no muestra el cuerpo (FIX-23) | `test_ssrf_bloquea_red_interna` |
| V20 | Control de acceso roto: `/admin/usuarios?rol=admin` | A01 / CWE-285 | 267 | El rol sale solo de la sesión firmada (FIX-11) | `test_admin_no_se_obtiene_por_parametro` |
| V21 | Hashes de contraseña mostrados en el panel admin | A02 / CWE-200 | 268 | Se omite la columna de contraseña (FIX-24) | `test_admin_no_expone_hashes` |
| V22 | `/api/pagos/config` devuelve la clave `sk_live_…` sin autenticación | A02, A05 / CWE-200 | 274-276 | Solo admin y nunca devuelve la clave (FIX-25) | `test_api_key_no_expuesta` |
| V23 | Sin cabeceras de seguridad (CSP, X-Frame-Options, nosniff…) | A05 / CWE-693, CWE-1021 | — | `after_request` agrega CSP, X-Frame-Options, nosniff, Referrer-Policy, COOP/CORP (FIX-09) | `test_cabeceras_de_seguridad` |
| V24 | Errores con detalles internos (modo debug, trazas) | A05 / CWE-209 | — | Manejadores de error genéricos con código de seguimiento (FIX-10) | revisión de código |
| V25 | Dependencias con vulnerabilidades conocidas | A06 / CWE-1104 | requirements | Ver sección 5 | `pip-audit` |

### 3.1 Antes y después de los cambios más importantes

**V07 / V08 – SQL Injection**
```python
# ANTES
query = "SELECT * FROM usuarios WHERE usuario = '" + usuario + "' AND password = '" + md5(password) + "'"
fila = get_db().execute(query).fetchone()

# DESPUÉS
fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
valido = check_password_hash(fila["password_hash"], password)   # la contraseña se compara aparte, con hash salado
```

**V09 / V10 – XSS**
```python
# ANTES: texto del usuario insertado directo y plantilla con "| safe"
return pagina(f"<p>Resultados para: {q}</p>")      # BASE: {{ contenido | safe }}

# DESPUÉS: Markup.format escapa cada dato; la plantilla ya no usa "| safe"
return pagina(H("<p>Resultados para: {q}</p>", q=q))  # BASE: {{ contenido }}
```

**V16 – Inyección de comandos**
```python
# ANTES
salida = subprocess.check_output(f"ping {opcion} 1 " + host, shell=True, ...)

# DESPUÉS
if not HOST_RE.match(host):            # ^(?!-)[A-Za-z0-9.-]{1,253}$
    abort(400)
subprocess.run([ping, opcion, "1", host], shell=False, timeout=10, capture_output=True, text=True)
```

**V17 – Path traversal**
```python
# ANTES
ruta = os.path.join(FACTURAS_DIR, archivo); open(ruta)

# DESPUÉS
m = FACTURA_RE.match(archivo)          # ^factura_(\d{1,6})\.txt$
ruta = os.path.realpath(os.path.join(FACTURAS_DIR, archivo))
if os.path.dirname(ruta) != os.path.realpath(FACTURAS_DIR): abort(404)
```

**V18 – Deserialización**
```python
# ANTES
prefs = pickle.loads(base64.b64decode(datos))

# DESPUÉS
prefs = json.loads(datos)
if not (prefs.get("tema") in TEMAS and prefs.get("idioma") in IDIOMAS): abort(400)
```

**V19 – SSRF**
```python
# ANTES
r = requests.get(url, timeout=5)

# DESPUÉS
if not _url_permitida(url):            # esquema http/https y todas las IP resueltas deben ser públicas (ip.is_global)
    abort(400)
r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
```

**V20 – Control de acceso**
```python
# ANTES
if request.args.get("rol") == "admin" or session.get("rol") == "admin":

# DESPUÉS
@admin_required        # solo session["rol"] == "admin" (cookie firmada por el servidor)
```

## 4. Hallazgos del análisis estático (Bandit)

| Severidad | Antes (hallazgos de `app_vulnerable.py`) | Después |
|---|---|---|
| Alta (3) | B324 hash MD5 · B602 `subprocess` con `shell=True` · B201 Flask con `debug=True` | 0 |
| Media (4) | B608 SQL por concatenación (×2) · B301 `pickle` · B104 escucha en todas las interfaces | 0 |
| Baja (4) | B105 contraseñas/secretos en el código (×2) · B403 import `pickle` · B404 import `subprocess` | 0 |

Dos líneas llevan `# nosec` justificado: `import subprocess` (se usa sin shell y con entrada validada) y `Markup(plantilla).format(...)` (la plantilla es un literal del código y `.format()` escapa los datos).

## 5. Gestión de dependencias

| Paquete | Versión original | Vulnerabilidades conocidas (pip-audit) | Versión actualizada |
|---|---|---|---|
| Flask | 2.3.3 | 1 | 3.1.3 |
| Werkzeug | 2.3.7 | 9 | 3.1.9 |
| Jinja2 | 3.1.2 | 5 | 3.1.6 |
| requests | 2.31.0 | 3 | 2.34.2 |
| urllib3 | 1.26.18 | 8 | 2.8.0 |
| idna | 3.6 | 2 | 3.20 |
| certifi | 2023.7.22 | 2 | 2026.11.20 |
| MarkupSafe, itsdangerous, blinker, click, charset-normalizer, prometheus-client, prometheus-flask-exporter | — | 0 | actualizados a la última versión |
| gunicorn | (no existía) | — | 27.0.1 (servidor WSGI de producción) |
| **Total** | | **30** | **0** |

Cómo se verificó que las actualizaciones no introducen problemas nuevos:

1. `pip-audit -r requirements.txt` sobre el árbol completo de dependencias → "No known vulnerabilities found".
2. `pip check` → sin conflictos entre paquetes.
3. Las 23 pruebas de seguridad pasan con las versiones nuevas (y también con las antiguas, es decir, la corrección del código no depende de la actualización).
4. El workflow `.github/workflows/verificar-dependencias.yml` repite 1–3 en cada Pull Request de Dependabot antes de fusionar.
5. El pipeline de Jenkins se vuelve a ejecutar manualmente tras la fusión con `APP_VERSION=corregida` (podría automatizarse con un webhook de GitHub).

Configuración: `.github/dependabot.yml` cubre `pip`, `docker` (Dockerfile, Prometheus, Grafana) y `github-actions`, con ejecución semanal y un solo PR agrupado para Python.

## 6. Pruebas dinámicas (OWASP ZAP) – a completar con tu ejecución

Ejecuta el pipeline dos veces (`APP_VERSION=vulnerable` y `corregida`, modo `full`) y registra aquí el resultado:

| Versión | Alertas Altas | Medias | Bajas | Informativas | Reporte |
|---|---|---|---|---|---|
| vulnerable | … | … | … | … | `zap_report_vulnerable.html` |
| corregida | … | … | … | … | `zap_report_corregida.html` |

Para cada alerta relevante del reporte "vulnerable" anota: nombre de la alerta ZAP → vulnerabilidad de la tabla 3 (V0x) → corrección aplicada. Mapeo esperado:

| Alerta típica de ZAP | Vulnerabilidad |
|---|---|
| SQL Injection | V07, V08 |
| Cross Site Scripting (Reflected / Persistent) | V09, V10 |
| Path Traversal | V17 |
| Remote OS Command Injection | V16 |
| Server Side Request Forgery | V19 |
| Content Security Policy (CSP) Header Not Set, Missing Anti-clickjacking Header, X-Content-Type-Options Missing | V23 |
| Absence of Anti-CSRF Tokens | V11 |
| Cookie No HttpOnly Flag / Cookie without SameSite | V02 |
| Application Error Disclosure / Server Leaks Version | V03, V24 |

## 7. Riesgos residuales (honestos, para el informe)

| Riesgo | Mitigación recomendada en producción |
|---|---|
| `/metrics` no tiene autenticación | Dejarlo solo en la red interna o detrás de un proxy con token |
| Sin HTTPS en el laboratorio (`COOKIE_SECURE=0`) | Terminar TLS en un proxy inverso y poner `COOKIE_SECURE=1` |
| Límite de intentos en memoria (solo 1 proceso) | Usar Redis o un WAF para limitar tasa |
| SSRF: la resolución DNS puede cambiar entre la validación y la petición (DNS rebinding) | Usar `IMG_ALLOWED_HOSTS` con lista blanca de dominios |
| Usuarios de demostración con contraseñas débiles (`123456`, `password`) | Son datos ficticios del enunciado; en producción exigir política de contraseñas y MFA |
| Servidor identifica su versión en la cabecera `Server` (gunicorn) | Ocultarla en el proxy inverso |
| SQLite sin cifrado en disco | Cifrado de volumen o motor de base de datos con cifrado |
