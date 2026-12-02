"""Pruebas automatizadas de seguridad (una por cada vulnerabilidad corregida)."""
import base64
import os
import pickle
import re
import sqlite3

from conftest import login, post


def texto(resp):
    return resp.get_data(as_text=True)


# --- Disponibilidad -----------------------------------------------------------
def test_health_ok(client):
    assert client.get("/health").get_json() == {"status": "ok"}


# --- Inyección SQL (A03) ------------------------------------------------------
def test_sqli_login_no_permite_bypass(client):
    r = login(client, "admin' --", "cualquiera")
    assert r.status_code in (400, 401), "El login se pudo saltar con inyección SQL"
    with client.session_transaction() as sesion:
        assert "id" not in sesion


def test_sqli_buscar_no_extrae_datos(client):
    r = client.get("/buscar", query_string={"q": "zzz' UNION SELECT usuario, password FROM usuarios --"})
    assert "admin" not in texto(r).split("<ul>")[-1]


# --- XSS (A03) ----------------------------------------------------------------
def test_xss_reflejado_escapado(client):
    r = client.get("/buscar", query_string={"q": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" not in texto(r)


def test_xss_almacenado_escapado(client):
    post(client, "/comentarios", {"autor": "x", "texto": "<img src=x onerror=alert(1)>"})
    assert "<img src=x onerror" not in texto(client.get("/comentarios"))


# --- Control de acceso (A01) --------------------------------------------------
def test_perfil_requiere_sesion(client):
    r = client.get("/perfil/1")
    assert "Tarjeta" not in texto(r), "Datos sensibles visibles sin iniciar sesión"


def test_idor_no_permite_ver_perfil_ajeno(client):
    login(client, "jperez", "123456")
    r = client.get("/perfil/1")
    assert r.status_code == 403


def test_tarjeta_siempre_enmascarada(client):
    login(client, "jperez", "123456")
    cuerpo = texto(client.get("/perfil/2"))
    assert "5500000000000004" not in cuerpo


def test_admin_no_se_obtiene_por_parametro(client):
    r = client.get("/admin/usuarios", query_string={"rol": "admin"})
    assert r.status_code in (302, 401, 403)


def test_admin_no_expone_hashes(client, admin_pass):
    login(client, "admin", admin_pass)
    cuerpo = texto(client.get("/admin/usuarios"))
    assert not re.search(r"\b[0-9a-f]{32}\b", cuerpo)
    assert "scrypt" not in cuerpo and "pbkdf2" not in cuerpo


def test_api_key_no_expuesta(client):
    assert "sk_live" not in texto(client.get("/api/pagos/config"))


# --- Inyección de comandos (A03) ----------------------------------------------
def test_inyeccion_de_comandos_bloqueada(client, admin_pass):
    login(client, "admin", admin_pass)
    r = client.get("/diagnostico", query_string={"host": "127.0.0.1; echo INYECCION_OK"})
    assert "INYECCION_OK" not in texto(r)
    assert r.status_code >= 400


# --- Path traversal (A01) -----------------------------------------------------
def test_path_traversal_bloqueado(client):
    login(client, "jperez", "123456")
    r = client.get("/factura", query_string={"archivo": "../../../../../../etc/passwd"})
    assert "root:" not in texto(r)


def test_factura_de_otro_usuario_denegada(client):
    login(client, "jperez", "123456")
    assert client.get("/factura", query_string={"archivo": "factura_1.txt"}).status_code == 403


# --- Deserialización insegura (A08) -------------------------------------------
def test_pickle_ya_no_se_deserializa(client):
    class P:
        def __reduce__(self):
            return (os.getcwd, ())

    carga = base64.b64encode(pickle.dumps(P())).decode()
    r = post(client, "/preferencias", {"datos": carga})
    assert r.status_code == 400
    assert os.getcwd() not in texto(r)


# --- SSRF (A10) ---------------------------------------------------------------
def test_ssrf_bloquea_red_interna(client):
    login(client, "jperez", "123456")
    for url in ("http://127.0.0.1:5000/api/pagos/config", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
        r = client.get("/vista-previa", query_string={"url": url})
        assert r.status_code in (400, 403), f"SSRF no bloqueado para {url}"


# --- Autenticación y sesión (A07) ---------------------------------------------
def test_contrasenas_no_estan_en_md5(mod):
    con = sqlite3.connect(mod.DB_PATH)
    valores = [str(v) for fila in con.execute("SELECT * FROM usuarios") for v in fila]
    con.close()
    assert not any(re.fullmatch(r"[0-9a-f]{32}", v) for v in valores), "Hay contraseñas con hash MD5"


def test_cookie_de_sesion_httponly_y_sin_cookie_extra(client):
    r = login(client, "jperez", "123456")
    cookies = r.headers.getlist("Set-Cookie")
    sesion = [c for c in cookies if c.startswith("session=")]
    assert sesion and "HttpOnly" in sesion[0]
    assert not any(c.startswith("recordar_usuario") for c in cookies)


def test_fuerza_bruta_se_bloquea(client):
    codigos = [login(client, "victima", f"mala{i}").status_code for i in range(8)]
    assert 429 in codigos, "No hay límite de intentos de login"


def test_debug_desactivado(mod):
    assert mod.DEBUG_ORIGINAL is False


# --- Configuración / logs (A05, A09) ------------------------------------------
def test_cabeceras_de_seguridad(client):
    h = client.get("/").headers
    assert "Content-Security-Policy" in h
    assert h.get("X-Frame-Options") == "DENY"
    assert h.get("X-Content-Type-Options") == "nosniff"


def test_csrf_es_obligatorio(client):
    r = client.post("/comentarios", data={"autor": "a", "texto": "b"})
    assert r.status_code == 400


def test_contrasena_no_se_registra_en_logs(client, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    login(client, "jperez", "ClaveSecretaDePrueba99")
    assert "ClaveSecretaDePrueba99" not in caplog.text
