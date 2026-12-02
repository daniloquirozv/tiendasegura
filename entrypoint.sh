#!/bin/sh
# Versión vulnerable: se ejecuta tal cual el código original (solo para laboratorio local).
# Versión corregida: servidor WSGI gunicorn (1 proceso + hilos: el límite de intentos de login es en memoria).
set -e
if [ "$APP_VERSION" = "vulnerable" ]; then
    exec python app_vulnerable.py
fi
if python -c "import gunicorn" 2>/dev/null; then
    exec gunicorn --bind 0.0.0.0:5000 --workers 1 --threads 4 --access-logfile - app:app
fi
# Respaldo si gunicorn no está instalado (p. ej. con el requirements.txt original).
exec python app.py
