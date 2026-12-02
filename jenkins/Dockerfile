# Jenkins con el cliente de Docker y "docker compose" para poder construir imágenes y
# levantar contenedores (incluido OWASP ZAP) usando el Docker de TU equipo.
#   docker build -t jenkins-docker ./jenkins
#   docker run -d --name jenkins --restart unless-stopped --user root -p 8080:8080 -p 50000:50000 \
#     -v jenkins_home:/var/jenkins_home -v /var/run/docker.sock:/var/run/docker.sock jenkins-docker
# (Uso solo de laboratorio: montar el socket de Docker da control total del Docker del equipo.)
FROM jenkins/jenkins:lts-jdk17
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
 && install -m 0755 -d /etc/apt/keyrings \
 && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
 && chmod a+r /etc/apt/keyrings/docker.asc \
 && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" > /etc/apt/sources.list.d/docker.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin \
 && rm -rf /var/lib/apt/lists/*
