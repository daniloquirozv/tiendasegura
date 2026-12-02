"""
Genera tráfico "sospechoso" CONTRA TU PROPIA INSTANCIA LOCAL de TiendaSegura para
que aparezcan incidentes en Prometheus/Grafana (fuerza bruta, intentos de
inyección, accesos denegados, etc.) y puedas documentarlos.

Solo funciona contra localhost / contenedores locales. No usar contra otros sitios.

Uso (Windows, Mac o Linux; solo requiere Python 3.10+):
    python scripts/simular_incidentes.py                 # http://localhost:5000
    python scripts/simular_incidentes.py --rondas 3
"""
import argparse
import http.cookiejar
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

LOCALES = {"localhost", "127.0.0.1", "::1", "tiendasegura", "host.docker.internal"}


def abrir(opener, url, datos=None):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(datos).encode() if datos else None)
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="ignore")
    except urllib.error.URLError as e:
        sys.exit(f"No se pudo conectar a {url}: {e.reason}. ¿Está corriendo la app?")


def token_csrf(html):
    m = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)
    return m.group(1) if m else None


def post(opener, base, ruta, datos):
    """POST agregando el token CSRF cuando la app lo usa (versión corregida)."""
    _, html = abrir(opener, base + "/login")
    tok = token_csrf(html)
    if tok:
        datos = {**datos, "csrf_token": tok}
    return abrir(opener, base + ruta, datos)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:5000")
    ap.add_argument("--rondas", type=int, default=2)
    a = ap.parse_args()
    base = a.url.rstrip("/")
    if urllib.parse.urlparse(base).hostname not in LOCALES:
        sys.exit("Por seguridad este script solo ataca instancias locales.")

    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    anonimo = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    rutas_scanner = ["/.env", "/.git/config", "/admin", "/wp-login.php", "/phpmyadmin", "/backup.zip",
                     "/config.php", "/server-status", "/api/v1/users", "/console", "/debug", "/login.php"]
    for ronda in range(1, a.rondas + 1):
        print(f"--- Ronda {ronda}/{a.rondas} ---")
        print("1) Fuerza bruta: 12 logins fallidos contra 'admin'")
        codigos = [post(opener, base, "/login", {"usuario": "admin", "password": f"intento{i}"})[0] for i in range(12)]
        print("   códigos HTTP:", sorted(set(codigos)), "(401 = rechazado, 429 = bloqueado por exceso de intentos)")

        print("2) Intentos de inyección SQL (login y búsqueda)")
        post(opener, base, "/login", {"usuario": "' OR '1'='1' --", "password": "x"})
        abrir(opener, base + "/buscar?q=" + urllib.parse.quote("x' UNION SELECT usuario,password FROM usuarios --"))

        print("3) Escáner de rutas comunes (genera muchos 404)")
        n404 = sum(1 for _ in range(2) for r in rutas_scanner if abrir(anonimo, base + r)[0] == 404)
        print(f"   respuestas 404: {n404}")

        print("4) Cliente autenticado (jperez) intenta acceder a datos de otros y a funciones de admin")
        post(opener, base, "/login", {"usuario": "jperez", "password": "123456"})
        for ruta in ("/perfil/1", "/perfil/3", "/factura?archivo=factura_1.txt", "/admin/usuarios", "/api/pagos/config", "/diagnostico?host=127.0.0.1"):
            print(f"   {ruta} -> {abrir(opener, base + ruta)[0]} (403 = acceso denegado; en la versión vulnerable muestra datos)")

        print("5) Entradas maliciosas: path traversal, SSRF, objeto serializado y POST sin token CSRF")
        abrir(opener, base + "/factura?archivo=" + urllib.parse.quote("../../../../etc/passwd"))
        abrir(opener, base + "/vista-previa?url=" + urllib.parse.quote("http://127.0.0.1:5000/api/pagos/config"))
        post(opener, base, "/preferencias", {"datos": "gASVBQAAAAAAAACMAnBplC4="})
        print("   POST sin token CSRF ->", abrir(anonimo, base + "/comentarios", {"autor": "x", "texto": "sin token"})[0])

        print("6) XSS en comentarios y en la búsqueda")
        post(opener, base, "/comentarios", {"autor": "sim", "texto": "<script>alert(1)</script>"})
        abrir(opener, base + "/buscar?q=" + urllib.parse.quote("<script>alert(1)</script>"))
        time.sleep(3)
    print("Listo. Revisa Prometheus (/alerts) y el dashboard de Grafana en 1-2 minutos.")


if __name__ == "__main__":
    main()
