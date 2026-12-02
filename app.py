"""
TiendaSegura - VERSIÓN CORREGIDA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Esta versión corrige las vulnerabilidades de app_vulnerable.py manteniendo las
mismas rutas y funcionalidades. Cada corrección está marcada con un comentario
"FIX-nn" que se explica en docs/INFORME_SEGURIDAD.md (antes / después).
"""
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import shutil
# subprocess se usa sin shell y con entrada validada (ver /diagnostico)
import subprocess  # nosec B404
import time
import uuid
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, redirect, render_template_string, request, session
from markupsafe import Markup
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "tienda.db")
FACTURAS_DIR = os.path.join(DATA_DIR, "facturas")

# FIX-01: los secretos ya no están en el código; se leen del entorno.
# Si no existen, se generan al azar (las sesiones se invalidan al reiniciar).
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
# FIX-02: cookie de sesión endurecida (HttpOnly, SameSite, Secure opcional).
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = 1800  # 30 minutos
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # FIX: limita el tamaño de los POST
# FIX-03: DEBUG apagado por defecto (el debugger de Werkzeug permite ejecutar código).
app.config["DEBUG"] = False

ADMIN_USER = "admin"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(18)
PAGOS_API_KEY = os.environ.get("PAGOS_API_KEY", "")  # FIX-01: nunca se devuelve por HTTP

IMG_ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("IMG_ALLOWED_HOSTS", "").split(",") if h.strip()}

# FIX-04: el nivel de log por defecto es INFO y nunca se registran contraseñas.
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")
# Métrica nueva: eventos de seguridad por tipo (alimenta el panel de incidentes en Grafana)
EVENTOS = Counter("tiendasegura_eventos_seguridad_total", "Eventos de seguridad detectados", ["tipo"])


# ---------------------------------------------------------------------------
# Registro de eventos de seguridad (trazabilidad / auditoría)
# ---------------------------------------------------------------------------
def limpiar_log(valor, largo=80):
    """FIX-05: evita 'log injection' (saltos de línea/caracteres de control)."""
    return re.sub(r"[^\x20-\x7e]", "?", str(valor))[:largo]


def evento(tipo, **campos):
    EVENTOS.labels(tipo=tipo).inc()
    detalle = " ".join(f"{k}={limpiar_log(v)}" for k, v in campos.items())
    log.warning(
        "EVENTO_SEGURIDAD tipo=%s ip=%s req=%s ruta=%s %s",
        tipo, request.remote_addr, getattr(g, "request_id", "-"), limpiar_log(request.path), detalle,
    )


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """FIX-06: contraseñas con hash salado (scrypt/pbkdf2) en vez de MD5, y sin
    guardar el número de tarjeta completo (solo los últimos 4 dígitos).
    FIX: ya no se hace DROP TABLE en cada arranque."""
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS usuarios (id INTEGER PRIMARY KEY, usuario TEXT UNIQUE,
                               password_hash TEXT, email TEXT, rut TEXT, tarjeta_ult4 TEXT, rol TEXT);
        CREATE TABLE IF NOT EXISTS productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE IF NOT EXISTS comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    if c.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0] == 0:
        usuarios = [
            (1, ADMIN_USER, generate_password_hash(ADMIN_PASSWORD), "admin@tiendasegura.cl", "11.111.111-1", "1111", "admin"),
            # Usuarios de DEMOSTRACIÓN del enunciado (datos ficticios).
            (2, "jperez", generate_password_hash("123456"), "jperez@correo.cl", "12.345.678-9", "0004", "cliente"),
            (3, "mgonzalez", generate_password_hash("password"), "mgonzalez@correo.cl", "9.876.543-2", "0009", "cliente"),
        ]
        c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
        productos = [
            (1, "Zapatilla Running", 49990),
            (2, "Zapato Formal", 59990),
            (3, "Sandalia Verano", 19990),
            (4, "Bota Trekking", 89990),
        ]
        c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        ruta = os.path.join(FACTURAS_DIR, f"factura_{i}.txt")
        if not os.path.exists(ruta):
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# Hash "señuelo" para que el tiempo de respuesta sea parecido si el usuario no existe.
_HASH_SENUELO = generate_password_hash(secrets.token_hex(8))


# ---------------------------------------------------------------------------
# Plantillas
# FIX-07 (XSS): se eliminó "| safe" sobre texto sin sanitizar. 'contenido' debe ser
# Markup (construido con .format(), que escapa los datos); un str normal se escapa solo.
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


def H(plantilla, *args, **kwargs):
    """Atajo: Markup(plantilla).format(...) escapa automáticamente cada dato."""
    # Markup.format() escapa cada dato; la plantilla es siempre un literal del código.
    return Markup(plantilla).format(*args, **kwargs)  # nosec B704


def csrf_input():
    """FIX-08 (CSRF): campo oculto con el token de la sesión."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return H('<input type="hidden" name="csrf_token" value="{}">', session["csrf"])


# ---------------------------------------------------------------------------
# Hooks globales
# ---------------------------------------------------------------------------
@app.before_request
def antes():
    g.request_id = uuid.uuid4().hex[:12]
    # FIX-08 (CSRF): todo POST debe traer el token de la sesión.
    if request.method == "POST":
        enviado = request.form.get("csrf_token", "")
        esperado = session.get("csrf", "")
        if not esperado or not hmac.compare_digest(enviado, esperado):
            evento("csrf_invalido")
            abort(400)


@app.after_request
def cabeceras(resp):
    # FIX-09: cabeceras de seguridad HTTP.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Request-ID"] = getattr(g, "request_id", "-")
    return resp


# FIX-10: páginas de error genéricas (sin trazas ni detalles internos).
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
def error_http(e):
    return pagina(H("<p>Error {}: {}</p>", e.code, e.name)), e.code


@app.errorhandler(500)
@app.errorhandler(Exception)
def error_interno(e):
    if hasattr(e, "code") and isinstance(e.code, int) and e.code < 500:
        return error_http(e)
    log.exception("Error interno req=%s", getattr(g, "request_id", "-"))
    return pagina(H("<p>Error interno. Código de seguimiento: {}</p>", getattr(g, "request_id", "-"))), 500


def login_required(f):
    @wraps(f)
    def interno(*a, **k):
        if "id" not in session:
            evento("acceso_sin_login")
            return redirect("/login")
        return f(*a, **k)

    return interno


def admin_required(f):
    @wraps(f)
    @login_required
    def interno(*a, **k):
        # FIX-11: el rol sale SOLO de la sesión firmada, nunca de parámetros de la URL.
        if session.get("rol") != "admin":
            evento("acceso_denegado", usuario=session.get("usuario"))
            abort(403)
        return f(*a, **k)

    return interno


# Límite de intentos de login (FIX-12: fuerza bruta). En memoria: suficiente para 1 proceso.
_INTENTOS = {}
MAX_INTENTOS, VENTANA = 5, 300


def _clave_intento(usuario):
    return f"{request.remote_addr}|{usuario.lower()}"


def _bloqueado(clave):
    ahora = time.time()
    _INTENTOS[clave] = [t for t in _INTENTOS.get(clave, []) if ahora - t < VENTANA]
    return len(_INTENTOS[clave]) >= MAX_INTENTOS


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina(H("<p>Bienvenido, {}.</p><p>Tu tienda de calzado favorita.</p>", usuario))


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(H(
            """<form method="post">{}
            Usuario: <input name="usuario" maxlength="50"><br>
            Contraseña: <input name="password" type="password" maxlength="100"><br>
            <button>Ingresar</button></form>""",
            csrf_input(),
        ))

    usuario = request.form.get("usuario", "")[:50]
    password = request.form.get("password", "")[:100]
    clave = _clave_intento(usuario)

    if _bloqueado(clave):
        evento("login_bloqueado", usuario=usuario)
        return pagina(H("<p>Demasiados intentos. Espera unos minutos.</p>")), 429

    # FIX-04: se registra el intento SIN la contraseña.
    log.info("Intento de login usuario=%s", limpiar_log(usuario))

    # FIX-13 (SQL Injection): consulta parametrizada.
    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    hash_guardado = fila["password_hash"] if fila else _HASH_SENUELO
    valido = check_password_hash(hash_guardado, password) and fila is not None

    if valido:
        LOGIN_OK.inc()
        _INTENTOS.pop(clave, None)
        session.clear()  # FIX-14: evita fijación de sesión
        session.permanent = True
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        session["csrf"] = secrets.token_hex(16)
        log.info("Login exitoso usuario=%s ip=%s", fila["usuario"], request.remote_addr)
        # FIX-15: se eliminó la cookie "recordar_usuario" (sin HttpOnly y con datos en claro).
        return redirect(f"/perfil/{fila['id']}")

    LOGIN_FAIL.inc()
    _INTENTOS.setdefault(clave, []).append(time.time())
    evento("login_fallido", usuario=usuario)
    # FIX-07/FIX-16: mensaje genérico, sin reflejar el usuario ingresado.
    return pagina(H("<p>Usuario o contraseña incorrecta.</p>")), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
@login_required
def perfil(user_id):
    # FIX-17 (IDOR): solo el dueño del perfil o un admin pueden verlo.
    if session["id"] != user_id and session.get("rol") != "admin":
        evento("acceso_denegado", usuario=session.get("usuario"), objetivo=user_id)
        abort(403)
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        abort(404)
    return pagina(H(
        "<h2>Perfil de {usuario}</h2>"
        "<p>Email: {email}</p><p>RUT: {rut}</p>"
        "<p>Tarjeta: **** **** **** {tarjeta}</p><p>Rol: {rol}</p>"  # FIX-18: tarjeta enmascarada
        "<p><a href='/factura?archivo=factura_{id}.txt'>Ver factura</a></p>",
        usuario=fila["usuario"], email=fila["email"], rut=fila["rut"],
        tarjeta=fila["tarjeta_ult4"], rol=fila["rol"], id=fila["id"],
    ))


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")[:100]
    # FIX-13 (SQL Injection): parámetro enlazado; los '%' del LIKE van en el valor.
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)
    ).fetchall()
    items = Markup("").join(H("<li>{} - ${}</li>", f["nombre"], f["precio"]) for f in filas)
    # FIX-07 (XSS reflejado): H() escapa q.
    return pagina(H(
        """<form><input name="q" value="{q}" maxlength="100"><button>Buscar</button></form>
        <p>Resultados para: {q}</p><ul>{items}</ul>""",
        q=q, items=items,
    ))


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")[:50] or "anónimo"
        texto = request.form.get("texto", "")[:500]
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # FIX-07 (XSS almacenado): cada comentario se escapa al mostrarlo.
    lista = Markup("").join(H("<li><b>{}</b>: {}</li>", f["autor"], f["texto"]) for f in filas)
    return pagina(H(
        """<form method="post">{csrf}Nombre: <input name="autor" maxlength="50"><br>
        Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>""",
        csrf=csrf_input(), lista=lista,
    ))


HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9.-]{1,253}$")


@app.route("/diagnostico")
@admin_required  # FIX-19: función administrativa -> solo admin
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina(H('<form>Host a verificar: <input name="host" maxlength="253"><button>Ping</button></form>'))
    # FIX-20 (Inyección de comandos): validación estricta + sin shell + argumentos como lista.
    if not HOST_RE.match(host):
        evento("entrada_bloqueada", tipo_ataque="cmd_injection", valor=host)
        abort(400)
    opcion = "-n" if os.name == "nt" else "-c"
    ping = shutil.which("ping")
    if not ping:
        return pagina(H("<p>El comando ping no está disponible en este equipo.</p>")), 503
    try:
        # Sin shell, ruta absoluta y 'host' validado con HOST_RE.
        r = subprocess.run(  # nosec B603
            [ping, opcion, "1", host], shell=False, capture_output=True, text=True, timeout=10, check=False
        )
        salida = r.stdout or r.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired):
        salida = "No fue posible ejecutar el diagnóstico."
    return pagina(H("<pre>{}</pre>", salida))


FACTURA_RE = re.compile(r"^factura_(\d{1,6})\.txt$")


@app.route("/factura")
@login_required  # FIX-21: requiere sesión
def factura():
    archivo = request.args.get("archivo", "")
    # FIX-21 (Path Traversal): lista blanca de nombres + comprobación de ruta real.
    m = FACTURA_RE.match(archivo)
    if not m:
        evento("entrada_bloqueada", tipo_ataque="path_traversal", valor=archivo)
        abort(400)
    # FIX-17 (IDOR): una factura solo la ve su dueño o un admin.
    if int(m.group(1)) != session["id"] and session.get("rol") != "admin":
        evento("acceso_denegado", usuario=session.get("usuario"), objetivo=archivo)
        abort(403)
    ruta = os.path.realpath(os.path.join(FACTURAS_DIR, archivo))
    if os.path.dirname(ruta) != os.path.realpath(FACTURAS_DIR) or not os.path.isfile(ruta):
        abort(404)
    with open(ruta, encoding="utf-8") as f:
        return pagina(H("<pre>{}</pre>", f.read()))


TEMAS, IDIOMAS = {"claro", "oscuro"}, {"es", "en"}


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")[:1000]
        # FIX-22 (Deserialización insegura): JSON + validación en vez de pickle.
        try:
            prefs = json.loads(datos)
            if not (isinstance(prefs, dict) and prefs.get("tema") in TEMAS and prefs.get("idioma") in IDIOMAS):
                raise ValueError("formato inválido")
        except ValueError:
            evento("entrada_bloqueada", tipo_ataque="preferencias_invalidas")
            abort(400)
        return pagina(H("<p>Preferencias importadas: tema={}, idioma={}</p>", prefs["tema"], prefs["idioma"]))
    ejemplo = json.dumps({"tema": "oscuro", "idioma": "es"})
    return pagina(H(
        """<form method="post">{csrf}Pega tus preferencias exportadas (JSON):<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>""",
        csrf=csrf_input(), ejemplo=ejemplo,
    ))


def _url_permitida(url):
    """FIX-23 (SSRF): solo http/https hacia hosts públicos (o de la lista blanca)."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    host = p.hostname.lower()
    if IMG_ALLOWED_HOSTS and host not in IMG_ALLOWED_HOSTS:
        return False
    try:
        direcciones = {i[4][0] for i in socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80))}
    except socket.gaierror:
        return False
    for d in direcciones:
        ip = ipaddress.ip_address(d)
        if not ip.is_global:  # bloquea loopback, redes privadas, link-local (169.254.x.x), reservadas
            return False
    return True


@app.route("/vista-previa")
@login_required
def vista_previa():
    url = request.args.get("url", "")[:500]
    if not url:
        return pagina(H('<form>URL de imagen del producto: <input name="url" maxlength="500"><button>Ver</button></form>'))
    if not _url_permitida(url):
        evento("entrada_bloqueada", tipo_ataque="ssrf", valor=url)
        abort(400)
    try:
        # Sin redirecciones (evitan saltar a hosts internos) y sin mostrar el cuerpo remoto.
        r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
        tipo = r.headers.get("Content-Type", "desconocido")
        r.close()
    except requests.RequestException:
        return pagina(H("<p>No fue posible obtener la URL.</p>")), 502
    return pagina(H("<p>Código {}</p><p>Tipo de contenido: {}</p>", r.status_code, tipo))


@app.route("/admin/usuarios")
@admin_required  # FIX-11 (control de acceso roto)
def admin_usuarios():
    # FIX-24: no se expone el hash de contraseñas.
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = Markup("").join(
        H("<li>{} | {} | {} | {}</li>", f["id"], f["usuario"], f["email"], f["rol"]) for f in filas
    )
    return pagina(H("<h2>Usuarios</h2><ul>{}</ul>", lista))


@app.route("/api/pagos/config")
@admin_required  # FIX-01/FIX-25: ya no devuelve la API key; solo estado de configuración.
def config_pagos():
    return {"configurada": bool(PAGOS_API_KEY), "ambiente": os.environ.get("AMBIENTE", "desarrollo")}


# FIX-26: la base se inicializa al importar el módulo (gunicorn) y es idempotente.
os.makedirs(DATA_DIR, exist_ok=True)
init_db()

if __name__ == "__main__":
    # FIX-03: sin debug; por defecto solo escucha en localhost (en Docker se define HOST=0.0.0.0).
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)
