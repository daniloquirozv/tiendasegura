// =============================================================================
// Pipeline DevSecOps - TiendaSegura (OCY1102 - Evaluación Parcial 3)
//
// Etapas:  Checkout -> Construcción -> SAST (Bandit) -> Dependencias (pip-audit)
//          -> Pruebas de seguridad (pytest) -> Despliegue (Docker Compose + Grafana)
//          -> DAST (OWASP ZAP) -> Trazabilidad (reportes archivados)
//
// Parámetro APP_VERSION:
//   vulnerable -> analiza app_vulnerable.py (los hallazgos dejan el build en UNSTABLE = evidencia "antes")
//   corregida  -> analiza app.py (debe pasar; cualquier hallazgo FALLA el build = "quality gate")
//
// Funciona con Jenkins en Linux/Mac (sh) y Windows (bat) gracias a la función run().
// Requisitos: Docker (con "docker compose") accesible desde Jenkins y plugins estándar
// (Pipeline, Git, JUnit). Ver docs/GUIA_PASO_A_PASO.md.
// =============================================================================

// Ejecuta un comando según el sistema operativo y devuelve su código de salida.
def run(String cmd) {
    return isUnix() ? sh(script: cmd, returnStatus: true)
                    : bat(script: "@echo off\r\n" + cmd, returnStatus: true)
}

// Quality gate: versión corregida -> falla; versión vulnerable -> marca UNSTABLE.
def evaluar(String nombre, int rc, boolean exigir) {
    if (rc == 0) {
        echo "OK  - ${nombre}: sin hallazgos"
    } else if (exigir) {
        error("QUALITY GATE: ${nombre} detectó problemas (código ${rc}) en la versión corregida")
    } else {
        unstable("${nombre}: hallazgos detectados (código ${rc}) - esperado en la versión vulnerable")
    }
}

def mostrar(String archivo) {
    if (fileExists(archivo)) {
        echo readFile(file: archivo, encoding: 'UTF-8')
    }
}

def resultados = [:]

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 120, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '15'))
        disableConcurrentBuilds()
    }

    // Sin disparadores automáticos: la ejecución es manual (Build with Parameters), así el parámetro APP_VERSION
    // siempre es el que tú eliges. Para automatizarlo se puede agregar un webhook de GitHub (o pollSCM) con la
    // versión 'corregida' como valor por defecto.

    parameters {
        choice(name: 'APP_VERSION', choices: ['vulnerable', 'corregida'],
               description: 'Versión de la app a construir, analizar y desplegar')
        choice(name: 'ZAP_MODO', choices: ['full', 'baseline'],
               description: 'full = escaneo activo (encuentra SQLi/XSS, tarda más); baseline = solo pasivo (rápido)')
    }

    environment {
        RED   = 'tienda-net'
        IMAGEN = "tiendasegura:${params.APP_VERSION}"
        TOOLS  = "tiendasegura-tools:${params.APP_VERSION}-${env.BUILD_NUMBER}"
    }

    stages {

        stage('Checkout') {
            steps {
                script {
                    def scmVars = checkout scm
                    env.COMMIT = scmVars?.GIT_COMMIT ?: 'desconocido'
                    env.ARCHIVO_APP = (params.APP_VERSION == 'vulnerable') ? 'app_vulnerable.py' : 'app.py'
                    env.ARCHIVO_REQ = (params.APP_VERSION == 'vulnerable') ? 'requirements.vulnerable.txt' : 'requirements.txt'
                    env.EXIGIR = (params.APP_VERSION == 'corregida') ? 'true' : 'false'
                    echo "Versión=${params.APP_VERSION} commit=${env.COMMIT} app=${env.ARCHIVO_APP} deps=${env.ARCHIVO_REQ}"
                }
                dir('reportes') { writeFile file: '.keep', text: '' }
            }
        }

        stage('Construcción (Docker build)') {
            steps {
                script {
                    int rc = run("docker build --target runtime --build-arg APP_VERSION=${params.APP_VERSION} -t ${env.IMAGEN} -t ${env.IMAGEN}-${env.BUILD_NUMBER} .")
                    if (rc != 0) { error('Falló la construcción de la imagen de la aplicación') }
                    rc = run("docker build --target tools --build-arg APP_VERSION=${params.APP_VERSION} -t ${env.TOOLS} .")
                    if (rc != 0) { error('Falló la construcción de la imagen de herramientas de análisis') }
                    resultados['build'] = 'OK'
                }
            }
        }

        stage('SAST - Bandit (código)') {
            steps {
                script {
                    String n = "bandit-${env.BUILD_NUMBER}"
                    run("docker rm -f ${n}")
                    int rc = run("docker run --name ${n} ${env.TOOLS} bandit -r ${env.ARCHIVO_APP} -f txt -o /tmp/bandit.txt")
                    run("docker cp ${n}:/tmp/bandit.txt reportes/bandit_${params.APP_VERSION}.txt")
                    run("docker rm -f ${n}")
                    mostrar("reportes/bandit_${params.APP_VERSION}.txt")
                    resultados['bandit'] = rc
                    evaluar('Bandit (SAST)', rc, env.EXIGIR.toBoolean())
                }
            }
        }

        stage('Dependencias - pip-audit (SCA)') {
            steps {
                script {
                    String n = "audit-${env.BUILD_NUMBER}"
                    run("docker rm -f ${n}")
                    int rc = run("docker run --name ${n} ${env.TOOLS} pip-audit -r ${env.ARCHIVO_REQ} --no-deps --disable-pip -o /tmp/pip_audit.txt")
                    run("docker cp ${n}:/tmp/pip_audit.txt reportes/pip_audit_${params.APP_VERSION}.txt")
                    run("docker rm -f ${n}")
                    mostrar("reportes/pip_audit_${params.APP_VERSION}.txt")
                    resultados['pip-audit'] = rc
                    evaluar('pip-audit (dependencias vulnerables)', rc, env.EXIGIR.toBoolean())
                }
            }
        }

        stage('Pruebas de seguridad (pytest)') {
            steps {
                script {
                    String n = "pytest-${env.BUILD_NUMBER}"
                    run("docker rm -f ${n}")
                    int rc = run("docker run --name ${n} ${env.TOOLS} python -m pytest tests -q --junitxml=/tmp/junit.xml")
                    run("docker cp ${n}:/tmp/junit.xml reportes/junit_${params.APP_VERSION}.xml")
                    run("docker rm -f ${n}")
                    resultados['pytest'] = rc
                    evaluar('Pruebas de seguridad automatizadas', rc, env.EXIGIR.toBoolean())
                }
            }
            post {
                always { junit testResults: "reportes/junit_${params.APP_VERSION}.xml", allowEmptyResults: true, skipMarkingBuildUnstable: true }
            }
        }

        stage('Despliegue (Docker Compose + monitorización)') {
            steps {
                script {
                    withEnv(["APP_VERSION=${params.APP_VERSION}"]) {
                        int rc = run('docker compose up -d --build')
                        if (rc != 0) { error('Falló el despliegue con docker compose') }
                    }
                    // Espera a que la app responda dentro de la red de Docker.
                    timeout(time: 3, unit: 'MINUTES') {
                        waitUntil {
                            return run("docker run --rm --network ${env.RED} curlimages/curl:8.10.1 -fsS http://tiendasegura:5000/health") == 0
                        }
                    }
                    int rcProm = run("docker run --rm --network ${env.RED} curlimages/curl:8.10.1 -fsS http://prometheus:9090/-/ready")
                    int rcGraf = run("docker run --rm --network ${env.RED} curlimages/curl:8.10.1 -fsS http://grafana:3000/api/health")
                    resultados['despliegue'] = (rcProm == 0 && rcGraf == 0) ? 'OK (app + Prometheus + Grafana)' : 'app OK, revisar monitorización'
                    echo "Aplicación: http://localhost:5000 | Prometheus: http://localhost:9090 | Grafana: http://localhost:3000"
                }
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                script {
                    String n = "zap-${env.BUILD_NUMBER}"
                    String vol = "zapwrk-${env.BUILD_NUMBER}"
                    String herramienta = (params.ZAP_MODO == 'full') ? 'zap-full-scan.py' : 'zap-baseline.py'
                    run("docker rm -f ${n}")
                    run("docker volume rm -f ${vol}")
                    // ZAP escanea la app por su nombre dentro de la red de Docker (evita problemas con localhost).
                    int rc = run("docker run --name ${n} --user root --network ${env.RED} -v ${vol}:/zap/wrk ghcr.io/zaproxy/zaproxy:stable ${herramienta} -t http://tiendasegura:5000 -r zap_report.html -J zap_report.json -m 2 -z \"-config scanner.maxScanDurationInMins=20 -config scanner.maxRuleDurationInMins=2 -config scanner.threadPerHost=4\"")
                    run("docker cp ${n}:/zap/wrk/zap_report.html reportes/zap_report_${params.APP_VERSION}.html")
                    run("docker cp ${n}:/zap/wrk/zap_report.json reportes/zap_report_${params.APP_VERSION}.json")
                    run("docker rm -f ${n}")
                    run("docker volume rm -f ${vol}")
                    resultados['zap'] = rc
                    // Códigos de ZAP: 0 = sin alertas, 1 = alertas FAIL, 2 = alertas WARN, 3 = error de la herramienta
                    if (rc >= 3) {
                        error("OWASP ZAP no terminó correctamente (código ${rc})")
                    } else if (rc == 0) {
                        echo 'OK  - ZAP: sin alertas'
                    } else if (env.EXIGIR.toBoolean() && rc == 1) {
                        error('QUALITY GATE: ZAP encontró alertas de nivel FAIL en la versión corregida')
                    } else {
                        unstable("ZAP reportó alertas (código ${rc}). Revisar reportes/zap_report_${params.APP_VERSION}.html")
                    }
                }
            }
        }
    }

    post {
        always {
            script {
                // Trazabilidad: qué se construyó, desde qué commit y qué resultado dio cada control.
                def lineas = [
                    "Proyecto: TiendaSegura (OCY1102 EP3)",
                    "Inicio del build: ${new Date(currentBuild.startTimeInMillis).toString()}",
                    "Job: ${env.JOB_NAME}  Build: #${env.BUILD_NUMBER}",
                    "URL del build: ${env.BUILD_URL}",
                    "Commit: ${env.COMMIT}",
                    "Versión analizada: ${params.APP_VERSION}",
                    "Modo ZAP: ${params.ZAP_MODO}",
                    "Resultado del build: ${currentBuild.currentResult}",
                    "--- Resultados por control (0 = sin hallazgos) ---"
                ]
                for (e in resultados) { lineas << "${e.key}: ${e.value}".toString() }
                writeFile file: "reportes/trazabilidad_${params.APP_VERSION}_build${env.BUILD_NUMBER}.txt", text: lineas.join('\n') + '\n'
                // Limpieza de contenedores auxiliares (la app desplegada se mantiene en ejecución).
                for (c in ['bandit', 'audit', 'pytest', 'zap']) { run("docker rm -f ${c}-${env.BUILD_NUMBER}") }
                run("docker volume rm -f zapwrk-${env.BUILD_NUMBER}")
            }
            archiveArtifacts artifacts: 'reportes/**', allowEmptyArchive: true, fingerprint: true
        }
        success  { echo 'Pipeline finalizado correctamente.' }
        unstable { echo 'Pipeline finalizado con hallazgos de seguridad (revisar reportes archivados).' }
        failure  { echo 'Pipeline falló: revisar la etapa marcada en rojo.' }
    }
}
