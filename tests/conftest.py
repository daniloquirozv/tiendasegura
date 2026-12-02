"""
Fixtures de las pruebas de seguridad.

Por defecto prueban app.py (versión corregida). Para demostrar que la versión
vulnerable FALLA estas mismas pruebas (evidencia "antes"):

    APP_MODULE=app_vulnerable pytest tests -q     (o APP_VERSION=vulnerable)
"""
import importlib
import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

APP_MODULE = os.environ.get("APP_MODULE") or (
    "app_vulnerable" if os.environ.get("APP_VERSION") == "vulnerable" else "app"
)
ADMIN_PASS_FIXED = "Admin#Prueba2026"

# Debe definirse ANTES de importar app.py (se lee al importar).
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="tienda_test_"))
os.environ.setdefault("ADMIN_PASSWORD", ADMIN_PASS_FIXED)
os.environ.setdefault("SECRET_KEY", "clave-solo-para-pruebas")


@pytest.fixture(scope="session")
def mod():
    m = importlib.import_module(APP_MODULE)
    m.DEBUG_ORIGINAL = m.app.config["DEBUG"]  # valor tal como lo deja el código
    if APP_MODULE == "app_vulnerable":
        m.init_db()  # la versión vulnerable crea la base solo en __main__
    return m


@pytest.fixture()
def es_vulnerable():
    return APP_MODULE == "app_vulnerable"


@pytest.fixture()
def admin_pass(es_vulnerable):
    return "admin123" if es_vulnerable else ADMIN_PASS_FIXED


@pytest.fixture()
def client(mod):
    # Que los errores devuelvan 500 en vez de lanzar excepciones (comportamiento real).
    mod.app.config.update(TESTING=False, DEBUG=False, PROPAGATE_EXCEPTIONS=False)
    if hasattr(mod, "_INTENTOS"):
        mod._INTENTOS.clear()
    return mod.app.test_client()


def post(client, url, data, **kw):
    """POST que agrega el token CSRF si la app lo usa."""
    client.get("/login")
    with client.session_transaction() as s:
        token = s.get("csrf")
    if token:
        data = {**data, "csrf_token": token}
    return client.post(url, data=data, **kw)


def login(client, usuario, password):
    return post(client, "/login", {"usuario": usuario, "password": password})
